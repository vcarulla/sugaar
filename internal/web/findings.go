package web

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/match"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/texts"
	"github.com/vcarulla/sugaar/internal/vault"
)

// A company can have hundreds of thousands of vulnerabilities. The program keeps them assessed and
// the page only receives totals and the rows it is showing.
type picture struct {
	key      string
	stamp    string          // of the findings themselves: it only changes if they do
	all      []match.Finding // most urgent first; nobody changes them
	names    map[string]string
	byCVE    map[string][]int32
	groups   []match.Group
	counts   counts
	cloud    []point
	options  choices
	rows     map[rowKey]count
	hosts    map[string]count
	affected map[[2]string]bool // product and version with something found, decided or not
	reopened map[int64]msg.M    // decision that no longer covers what is known, and why
	texts    map[string]string  // description and weakness of each CVE, in lower case: from the first search on
	cut      []string           // hosts with more vulnerabilities than are kept
	lists    *lists             // kept while only your own data changes
	last     struct {
		filter string
		result
	}
}

type rowKey struct{ product, version, component, environment string }

type count struct{ CVEs, Priority, Patches int }

// counts of pending CVEs, not repeated by host.
type counts struct {
	Total    int    `json:"total"`
	Urgent   int    `json:"urgent"`
	KEV      int    `json:"kev"`
	Reopened int    `json:"reopened"`
	Products int    `json:"products"` // in products
	Packages int    `json:"packages"` // in packages
	Unscored int    `json:"unscored"` // packages without CVSS, decided or not
	Priority [5]int `json:"priority"`
}

type point struct {
	CVE      string  `json:"cve"`
	Product  string  `json:"product"`
	Version  string  `json:"version"`
	Priority int     `json:"priority"`
	CVSS     float64 `json:"cvss"`
	EPSS     float64 `json:"epss"`
}

// choices are the values that can be chosen in the filters.
type choices struct {
	Products []string `json:"products"`
	Places   []string `json:"places"`
}

type result struct {
	chosen []int32
	unique int
}

// picture assesses everything, unless nothing was saved since the last time.
func (s *Server) picture(ctx context.Context, tx *sql.Tx, writes, listWrites int64) (*picture, error) {
	// Someone else may write too, such as «sugaar update» in a terminal: the marks notice it.
	m, err := readMarks(ctx, tx)
	if err != nil {
		return nil, err
	}
	today := model.Today()
	key := fmt.Sprint(writes, "|", m.Mark, "|", m.Data, "|", today)
	s.pictures.Lock()
	defer s.pictures.Unlock()
	if p := s.pictures.last; p != nil && p.key == key {
		return p, nil
	}
	var known *lists
	if p := s.pictures.last; p != nil {
		known = p.lists
	}
	s.pictures.last = nil // two at once would take twice the memory
	if k := fmt.Sprint(listWrites, "|", m.Data); known == nil || known.key != k {
		if known, err = readLists(ctx, tx); err != nil {
			return nil, err
		}
		known.key = k
	}
	t, err := model.Read(ctx, tx)
	if err != nil {
		return nil, err
	}
	hs, err := match.MatchAll(ctx, tx, t, today)
	if err != nil {
		return nil, err
	}
	p := newPicture(hs)
	p.key, p.stamp, p.lists = key, stampOf(hs), known
	for _, h := range hs {
		if _, has := p.names[h.Product]; !has {
			p.names[h.Product] = h.Product
			if strings.Contains(h.Product, ":") {
				if p.names[h.Product], err = feeds.Name(ctx, tx, h.Product); err != nil {
					return nil, err
				}
			}
		}
	}
	s.pictures.last = p
	return p, nil
}

var seed = maphash.MakeSeed()

func stampOf(hs []match.Finding) string {
	var h maphash.Hash
	h.SetSeed(seed)
	var b [17]byte
	for i := range hs {
		x := &hs[i]
		for _, s := range []string{x.CVE, x.Product, x.Version, x.Component, x.Environment, x.Exposure, x.KEV, x.Fixed, x.Latest, x.Decision} {
			h.WriteString(s)
			h.WriteByte(0)
		}
		binary.LittleEndian.PutUint64(b[:], math.Float64bits(x.EPSS))
		binary.LittleEndian.PutUint64(b[8:], math.Float64bits(x.CVSSOr(-1)))
		b[16] = byte(x.Priority)
		if x.Reopened != nil {
			h.WriteString(x.Reopened.State + x.Reopened.Reason)
			h.WriteByte(1)
		}
		h.Write(b[:])
	}
	return strconv.FormatUint(h.Sum64(), 16)
}

func newPicture(hs []match.Finding) *picture {
	p := &picture{all: hs, names: map[string]string{}, cut: []string{}, byCVE: map[string][]int32{}, cloud: []point{}, rows: map[rowKey]count{}, hosts: map[string]count{},
		affected: map[[2]string]bool{}, reopened: map[int64]msg.M{}, options: choices{[]string{}, []string{}}}
	products, places := map[string]bool{}, map[string]bool{}
	pending, cves := []*match.Finding{}, []string{}
	each := map[string]int{}
	for i := range hs {
		h := &hs[i]
		if each[h.Machine()]++; each[h.Machine()] == match.MaxPerHost {
			p.cut = append(p.cut, h.Machine())
		}
		if p.byCVE[h.CVE] == nil {
			cves = append(cves, h.CVE) // by its most urgent place
		}
		p.byCVE[h.CVE] = append(p.byCVE[h.CVE], int32(i))
		products[h.Product], places[h.Component] = true, true
		if h.Reopened != nil {
			p.reopened[h.Reopened.ID] = h.Reopened.By
		}
		if h.Decision == "" {
			pending = append(pending, h)
		}
	}
	// CVE by CVE, so as not to have to remember which ones each total already includes.
	type tally struct {
		count
		last int // CVE already counted
	}
	rows, hosts, patches, dots := map[rowKey]*tally{}, map[string]*tally{}, map[[3]string]bool{}, map[[3]int]bool{}
	for n, cve := range cves {
		var priorities [5]bool
		var some, urgent, kev, reopened, product, packages, unscored bool
		for _, i := range p.byCVE[cve] {
			h := &hs[i]
			unscored = unscored || h.Kind == "pkg" && h.CVSS == nil
			if h.Decision != "" {
				p.affected[[2]string{h.Product, h.Version}] = true
				continue
			}
			k := rowKey{h.Product, h.Version, h.Component, h.Environment}
			if rows[k] == nil {
				rows[k] = &tally{count{Priority: h.Priority}, -1}
				p.affected[[2]string{h.Product, h.Version}] = true
			}
			if hosts[h.Host] == nil {
				hosts[h.Host] = &tally{count{Priority: h.Priority}, -1}
			}
			for _, x := range []*tally{rows[k], hosts[h.Host]} {
				x.Priority = min(x.Priority, h.Priority)
				if x.last != n {
					x.last = n
					x.CVEs++
				}
			}
			if patch := [3]string{h.Host, h.Component, h.Product}; h.Action == "update" && !patches[patch] {
				patches[patch] = true
				hosts[h.Host].Patches++
			}
			// Those that would be drawn one on top of the other are sent once: the first is the most urgent.
			if !some && h.CVSS != nil {
				dot := [3]int{int(math.Round(*h.CVSS * 10)), int(math.Round(math.Log10(max(h.EPSS, 1e-4)) * 25)), max(h.Priority, 3)}
				if !dots[dot] {
					dots[dot] = true
					p.cloud = append(p.cloud, point{h.CVE, h.Product, h.Version, h.Priority, *h.CVSS, h.EPSS})
				}
			}
			some, urgent, kev, reopened = true, urgent || h.Priority <= 3, kev || h.KEV != "", reopened || h.Reopened != nil
			product, packages = product || h.Kind != "pkg", packages || h.Kind == "pkg"
			priorities[h.Priority-1] = true
		}
		for _, x := range []struct {
			is bool
			n  *int
		}{{some, &p.counts.Total}, {urgent, &p.counts.Urgent}, {kev, &p.counts.KEV}, {reopened, &p.counts.Reopened}, {product, &p.counts.Products},
			{packages, &p.counts.Packages}, {unscored, &p.counts.Unscored}} {
			if x.is {
				*x.n++
			}
		}
		for i, is := range priorities {
			if is {
				p.counts.Priority[i]++
			}
		}
	}
	for k, x := range rows {
		p.rows[k] = x.count
	}
	for k, x := range hosts {
		p.hosts[k] = x.count
	}
	p.groups = match.GroupFindings(pending)
	for x := range products {
		p.options.Products = append(p.options.Products, x)
	}
	for x := range places {
		p.options.Places = append(p.options.Places, x)
	}
	slices.Sort(p.options.Products)
	slices.Sort(p.options.Places)
	return p
}

// look answers with the picture and a transaction of the same instant.
func look[T any](ctx context.Context, s *Server, f func(*sql.Tx, *picture) (T, error)) (none T, err error) {
	writes, listWrites := s.b.Writes(), s.b.ListWrites() // before the transaction: what is saved meanwhile must not look already seen
	tx, err := s.b.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return none, err
	}
	defer tx.Rollback()
	p, err := s.picture(ctx, tx, writes, listWrites)
	if err != nil {
		return none, err
	}
	return f(tx, p)
}

// severity as the page names it.
func severity(c *float64) string {
	switch {
	case c == nil:
		return "none"
	case *c >= 9:
		return "critical"
	case *c >= 7:
		return "high"
	case *c >= 4:
		return "medium"
	}
	return "low"
}

// filter chooses and sorts. A value that does not exist simply finds nothing.
func (p *picture) filter(ctx context.Context, q vault.Querier, v url.Values, lock interface {
	Lock()
	Unlock()
}) (result, error) {
	fields := []string{}
	for _, k := range []string{"t", "p", "kind", "product", "place", "host", "env", "exposure", "severity", "kev", "decided", "reopened", "o", "d"} {
		fields = append(fields, v.Get(k))
	}
	key := strings.Join(fields, "\x00")
	lock.Lock()
	defer lock.Unlock()
	if p.last.chosen != nil && p.last.filter == key {
		return p.last.result, nil
	}
	search := strings.ToLower(strings.TrimSpace(v.Get("t")))
	if search != "" && p.texts == nil {
		if err := p.readTexts(ctx, q); err != nil {
			return result{}, err
		}
	}
	is := func(k, value string) bool { x := v.Get(k); return x == "" || x == value }
	out, seen := []int32{}, map[string]bool{}
	for i, h := range p.all {
		if h.Decision != "" && v.Get("decided") == "" || h.Reopened == nil && v.Get("reopened") != "" || h.KEV == "" && v.Get("kev") != "" ||
			!is("p", strconv.Itoa(h.Priority)) || !is("kind", h.Kind) || !is("product", h.Product) || !is("place", h.Component) || !is("host", h.Host) ||
			!is("env", h.Environment) || !is("exposure", h.Exposure) || !is("severity", severity(h.CVSS)) {
			continue
		}
		if search != "" && !strings.Contains(p.texts[h.CVE], search) &&
			!strings.Contains(strings.ToLower(h.CVE+" "+p.names[h.Product]+" "+h.Version+" "+h.Component), search) {
			continue
		}
		out = append(out, int32(i))
		seen[h.CVE] = true
	}
	if by := order[v.Get("o")]; by != nil {
		sign := 1
		if v.Get("d") != "" {
			sign = -1
		}
		slices.SortStableFunc(out, func(a, b int32) int { return sign * by(p, &p.all[a], &p.all[b]) })
	}
	p.last.filter, p.last.result = key, result{out, len(seen)}
	return p.last.result, nil
}

var order = map[string]func(p *picture, a, b *match.Finding) int{
	"priority":  func(_ *picture, a, b *match.Finding) int { return cmp.Compare(a.Priority, b.Priority) },
	"cve":       func(_ *picture, a, b *match.Finding) int { return natural(a.CVE, b.CVE) },
	"product":   func(p *picture, a, b *match.Finding) int { return natural(p.names[a.Product], p.names[b.Product]) },
	"component": func(_ *picture, a, b *match.Finding) int { return natural(a.Component, b.Component) },
	"cvss": func(_ *picture, a, b *match.Finding) int {
		return cmp.Compare(a.CVSSOr(-1), b.CVSSOr(-1))
	},
	"epss":      func(_ *picture, a, b *match.Finding) int { return cmp.Compare(a.EPSS, b.EPSS) },
	"fixed":     func(_ *picture, a, b *match.Finding) int { return natural(a.Fixed, b.Fixed) },
	"published": func(_ *picture, a, b *match.Finding) int { return strings.Compare(a.Published, b.Published) },
}

// natural compares as a person would: 9 before 10, and without telling upper from lower case.
func natural(a, b string) int {
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	number := func(s string, i int) (string, int) {
		j := i
		for j < len(s) && digit(s[j]) {
			j++
		}
		return strings.TrimLeft(s[i:j], "0"), j
	}
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if digit(a[i]) && digit(b[j]) {
			var x, y string
			x, i = number(a, i)
			y, j = number(b, j)
			if c := cmp.Or(cmp.Compare(len(x), len(y)), strings.Compare(x, y)); c != 0 {
				return c
			}
			continue
		}
		if x, y := unicode.ToLower(rune(a[i])), unicode.ToLower(rune(b[j])); a[i] < 128 && b[j] < 128 && x != y {
			return cmp.Compare(x, y)
		} else if (a[i] >= 128 || b[j] >= 128) && a[i] != b[j] {
			return cmp.Compare(a[i], b[j])
		}
		i, j = i+1, j+1
	}
	return cmp.Compare(len(a)-i, len(b)-j)
}

// about is what the list says about each CVE.
type about struct {
	description, vector, cwe string
}

func describer(ctx context.Context, q vault.Querier) (func(cve string) (about, error), func(), error) {
	st, err := q.PrepareContext(ctx, "SELECT detail, vector, cwe FROM cve WHERE cve=?")
	if err != nil {
		return nil, nil, err
	}
	return func(cve string) (a about, err error) {
		var packed []byte
		err = st.QueryRowContext(ctx, cve).Scan(&packed, &a.vector, &a.cwe)
		if errors.Is(err, sql.ErrNoRows) {
			return a, nil // only a custom source knows it
		}
		if err == nil {
			a.description, _, err = feeds.Detail(packed)
		}
		return a, err
	}, func() { st.Close() }, nil
}

func (p *picture) readTexts(ctx context.Context, q vault.Querier) error {
	describe, end, err := describer(ctx, q)
	if err != nil {
		return err
	}
	defer end()
	out := make(map[string]string, len(p.byCVE))
	for cve := range p.byCVE {
		a, err := describe(cve)
		if err != nil {
			return err
		}
		out[cve] = strings.ToLower(strings.ReplaceAll(a.cwe, ",", " ") + " " + a.description)
	}
	p.texts = out
	return nil
}

// of one vulnerability, everywhere.
func (p *picture) of(cve string) []match.Finding {
	hs := []match.Finding{}
	for _, i := range p.byCVE[cve] {
		hs = append(hs, p.all[i])
	}
	return hs
}

func (p *picture) view(cve, component string) string {
	b, _ := json.Marshal(match.ViewOf(p.of(cve), component))
	return string(b)
}

const (
	maxRows    = 10_000 // on a page, even when choosing to see all of them: more freeze the browser
	exportRows = 2_000  // in each part of an export
	maxSnippet = 130
)

// key identifies a row to decide on, with what is known about it now.
type key struct {
	CVE       string `json:"cve"`
	Component string `json:"component"`
	KEV       bool   `json:"kev"`
	View      string `json:"view"`
}

type shown struct {
	match.Finding
	Description string `json:"description"`
	View        string `json:"view"`
}

// slice of a list, with the page and how many there are.
func slice(xs []int32, page, size int) (_ []int32, now, pages int) {
	pages = max(1, (len(xs)+size-1)/size)
	now = min(pages, max(1, page))
	return xs[(now-1)*size : min(len(xs), now*size)], now, pages
}

func (s *Server) findings(ctx context.Context, v url.Values, user string) (any, error) {
	return look(ctx, s, func(tx *sql.Tx, p *picture) (any, error) {
		x, err := p.filter(ctx, tx, v, &s.pictures)
		if err != nil {
			return nil, err
		}
		var saved string
		if err := tx.QueryRowContext(ctx, "SELECT view FROM user WHERE name=?", user).Scan(&saved); err != nil {
			return nil, err
		}
		size := readView(saved).Findings
		if size == 0 {
			size = maxRows
		}
		n, _ := strconv.Atoi(v.Get("page"))
		chosen, page, pages := slice(x.chosen, n, size)
		describe, end, err := describer(ctx, tx)
		if err != nil {
			return nil, err
		}
		defer end()
		rows := []shown{}
		for _, i := range chosen {
			h := p.all[i]
			a, err := describe(h.CVE)
			if err != nil {
				return nil, err
			}
			rows = append(rows, shown{h, texts.Shorten(a.description, maxSnippet), p.view(h.CVE, h.Component)})
		}
		return map[string]any{"rows": rows, "total": len(x.chosen), "unique": x.unique, "page": page, "pages": pages}, nil
	})
}

// findingKeys are all the rows of a filter that can be decided on.
func (s *Server) findingKeys(ctx context.Context, v url.Values, _ string) (any, error) {
	return look(ctx, s, func(tx *sql.Tx, p *picture) (any, error) {
		x, err := p.filter(ctx, tx, v, &s.pictures)
		if err != nil {
			return nil, err
		}
		keys, seen := []key{}, map[[2]string]bool{}
		for _, i := range x.chosen {
			h := p.all[i]
			k := [2]string{h.CVE, h.Component}
			if h.Decision != "" || seen[k] {
				continue
			}
			if len(keys) == maxBatch {
				return nil, msg.E("There are too many: at most {max} can be chosen at once. Narrow the filter.", "max", maxBatch)
			}
			seen[k] = true
			keys = append(keys, key{h.CVE, h.Component, h.KEV != "", p.view(h.CVE, h.Component)})
		}
		return map[string]any{"rows": keys}, nil
	})
}

type exported struct {
	match.Finding
	Vector      string `json:"vector"`
	CWE         string `json:"cwe"`
	Description string `json:"description"`
}

// findingsExport gives a part at a time. The stamp says whether the data changed between two parts.
func (s *Server) findingsExport(ctx context.Context, v url.Values, _ string) (any, error) {
	return look(ctx, s, func(tx *sql.Tx, p *picture) (any, error) {
		x, err := p.filter(ctx, tx, v, &s.pictures)
		if err != nil {
			return nil, err
		}
		n, _ := strconv.Atoi(v.Get("page"))
		chosen, page, pages := slice(x.chosen, n, exportRows)
		describe, end, err := describer(ctx, tx)
		if err != nil {
			return nil, err
		}
		defer end()
		rows := []exported{}
		for _, i := range chosen {
			h := p.all[i]
			a, err := describe(h.CVE)
			if err != nil {
				return nil, err
			}
			rows = append(rows, exported{h, a.vector, strings.ReplaceAll(a.cwe, ",", " "), a.description})
		}
		return map[string]any{"rows": rows, "total": len(x.chosen), "page": page, "pages": pages, "stamp": p.stamp}, nil
	})
}

func (s *Server) hostFindings(ctx context.Context, v url.Values, _ string) (any, error) {
	return look(ctx, s, func(_ *sql.Tx, p *picture) (any, error) {
		hs, host := []match.Finding{}, v.Get("host")
		for _, h := range p.all {
			if h.Host == host && h.Decision == "" {
				hs = append(hs, h)
			}
		}
		return map[string]any{"rows": hs}, nil
	})
}
