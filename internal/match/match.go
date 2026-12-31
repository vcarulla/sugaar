// Package match joins inventory, KEV, EPSS, CVSS and exposure, and explains the priority.
package match

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
	"github.com/vcarulla/sugaar/internal/version"
)

type Finding struct {
	CVE          string   `json:"cve"`
	Kind         string   `json:"kind"` // product or pkg
	Product      string   `json:"product"`
	Version      string   `json:"version"`
	Host         string   `json:"host"`
	Component    string   `json:"component"`
	Environment  string   `json:"environment"`
	Exposure     string   `json:"exposure"`
	Seen         string   `json:"seen"`
	Priority     int      `json:"priority"`
	Reason       msg.M    `json:"reason"` // why it has its priority
	Certainty    string   `json:"certainty"`
	KEV          string   `json:"kev"`
	Ransomware   bool     `json:"ransomware"`
	Exploitation string   `json:"exploitation"`
	Automatic    bool     `json:"automatic"`   // it can be attacked in bulk, with nobody involved
	Control      bool     `json:"control"`     // it gives total control of the target
	AttackFrom   string   `json:"attack_from"` // CISA, CVSS or empty if nobody analyzed it
	Review       bool     `json:"review"`      // it is worth looking for traces of an intrusion
	EPSS         float64  `json:"epss"`
	Percentile   float64  `json:"percentile"`
	CVSS         *float64 `json:"cvss"`
	Published    string   `json:"published"`
	Fixed        string   `json:"fixed"`
	Latest       string   `json:"latest"` // without a fixed version, NVD sometimes gives the last affected one
	Action       string   `json:"action,omitempty"`
	Decision     string   `json:"decision"`
	Sources      []string `json:"sources"` // who says it is affected

	Reopened *Reopened `json:"reopened,omitempty"`

	ExploitedPer string `json:"exploited_per,omitempty"` // custom source that reports it as exploited
}

// CVSSOr gives its CVSS, or another value if it has none.
func (h *Finding) CVSSOr(other float64) float64 {
	if h.CVSS == nil {
		return other
	}
	return *h.CVSS
}

func (h *Finding) score() float64 { return h.CVSSOr(0) }

// Reopened: it had been decided, but the decision expired or something unknown came up.
type Reopened struct {
	ID     int64  `json:"id"`
	By     msg.M  `json:"by"`
	State  string `json:"state"`
	Reason string `json:"reason"` // what the user wrote
}

func (h *Finding) view() model.View {
	v := model.View{Exploited: h.exploited()}
	if h.Exposure == "internet" {
		// The packages of a system are exposed all together.
		p := h.Product
		if h.Kind == "pkg" {
			p = ""
		}
		v.Exposed = []string{p + "|" + h.Component}
	}
	return v
}

// ViewOf is what is known today about a vulnerability on a component, or on all of them with "*". It is
// saved with the decision: if something else comes up later, the decision is reopened.
func ViewOf(hs []Finding, component string) model.View {
	v := model.View{Exposed: []string{}}
	for _, h := range hs {
		if component != "*" && !strings.EqualFold(component, h.Component) {
			continue
		}
		x := h.view()
		v.Exploited = v.Exploited || x.Exploited
		v.Exposed = append(v.Exposed, x.Exposed...)
	}
	slices.Sort(v.Exposed)
	v.Exposed = slices.Compact(v.Exposed)
	return v
}

func (h *Finding) decide(ds []model.Decision, today string) {
	if len(ds) == 0 {
		return // almost always: view allocates
	}
	now := h.view()
	for _, d := range ds {
		if d.CVE != h.CVE || d.Component != "*" && !strings.EqualFold(d.Component, h.Component) {
			continue
		}
		if d.Covers(now, today) {
			h.Decision, h.Reopened = d.State+": "+d.Reason, nil
			return
		}
		var by []msg.M
		knew := d.Knew()
		if now.Exploited && !knew.Exploited {
			by = append(by, msg.T("it is now known to be exploited"))
		}
		if len(now.Exposed) > 0 && !slices.Contains(knew.Exposed, now.Exposed[0]) {
			by = append(by, msg.T("the host is exposed to the internet"))
		}
		if d.Expires != "" && d.Expires < today {
			by = append(by, msg.T("the decision expired"))
		}
		h.Reopened = &Reopened{d.ID, and(by), d.State, d.Reason}
	}
}

// and puts several reasons in one sentence.
func and(xs []msg.M) (m msg.M) {
	for i, x := range xs {
		if i == 0 {
			m = x
		} else {
			m = msg.T("{a} and {b}", "a", m, "b", x)
		}
	}
	return m
}

// vulns looks up what is known about each CVE, and remembers it.
type vulns struct {
	st   *sql.Stmt
	seen map[string]Finding
}

func newVulns(ctx context.Context, q vault.Querier) (*vulns, error) {
	// A custom source may talk about a CVE that the official lists do not have yet.
	st, err := q.PrepareContext(ctx, `SELECT c.cvss, coalesce(c.published, ''), coalesce(c.exploitation, ''), coalesce(k.added, ''),
		coalesce(k.ransomware, '') = 'Known', coalesce(e.epss, 0), coalesce(e.percentile, 0),
		coalesce(c.automatable, ''), coalesce(c.impact, ''), coalesce(c.vector, '')
		FROM (SELECT ? AS cve) x LEFT JOIN cve c ON c.cve=x.cve LEFT JOIN kev k ON k.cve=x.cve LEFT JOIN epss e ON e.cve=x.cve`)
	return &vulns{st, map[string]Finding{}}, err
}

func (f *vulns) read(ctx context.Context, cve string) (Finding, error) {
	x, has := f.seen[cve]
	if !has {
		x.CVE = cve
		var automatable, impact, vector string
		err := f.st.QueryRowContext(ctx, cve).Scan(&x.CVSS, &x.Published, &x.Exploitation, &x.KEV,
			&x.Ransomware, &x.EPSS, &x.Percentile, &automatable, &impact, &vector)
		if err != nil {
			return x, fmt.Errorf("%s: %w", cve, err)
		}
		x.Automatic, x.Control, x.AttackFrom = attack(automatable, impact, vector)
		f.seen[cve] = x
	}
	return x, nil
}

// rules of a catalog product, by CVE.
func rules(ctx context.Context, q vault.Querier, product string) (map[string][]version.Rule, error) {
	cat, g := catalog.Of(product), map[string][]version.Rule{}
	// NVD records some products both as a program and as a system: "Chrome", for example.
	otherPart := map[string]string{"a": "o", "o": "a"}[cat.Part]
	if !cat.Listed {
		otherPart = ""
	}
	for _, cpe := range cat.CPEs {
		vendor, name, _ := strings.Cut(cpe, ":")
		_, err := vault.Read(ctx, q, `SELECT r.cve, r.ranges FROM product p JOIN rule r ON r.product=p.id
			WHERE p.part IN (?, ?) AND p.vendor=? AND p.name=?`, func(r *sql.Rows, _ *struct{}) error {
			var cve string
			var b []byte
			if err := r.Scan(&cve, &b); err != nil {
				return err
			}
			rs, err := feeds.Ranges(b, cve, cpe)
			rs = slices.DeleteFunc(rs, func(x version.Rule) bool {
				return !cat.Listed && (cat.Editions != nil && !slices.Contains(cat.Editions, x.Edition) ||
					cat.Editions == nil && strings.HasPrefix(x.Edition, "enterprise"))
			})
			if len(rs) > 0 { // Coverage counts the CVEs
				g[cve] = append(g[cve], rs...)
			}
			return err
		}, cmp.Or(cat.Part, "a"), otherPart, vendor, name)
		if err != nil {
			return nil, err
		}
	}
	if cat.Listed && cat.Part != feeds.VendorPart {
		ids, err := feeds.Declareds(ctx, q, cat.CPEs[0])
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			_, err := vault.Read(ctx, q, "SELECT cve, ranges FROM rule WHERE product=?", func(r *sql.Rows, _ *struct{}) error {
				var cve string
				var b []byte
				if err := r.Scan(&cve, &b); err != nil {
					return err
				}
				rs, err := feeds.Ranges(b, cve, "vendor:"+product)
				g[cve] = append(g[cve], rs...)
				return err
			}, id)
			if err != nil {
				return nil, err
			}
		}
	}
	// The names a vendor uses can be very common ("core"), so the description also has to
	// talk about the product.
	words := strings.Fields(strings.ToLower(cat.Search))
	for _, n := range cat.Vendor {
		_, err := vault.Read(ctx, q, `SELECT r.cve, r.ranges, c.detail FROM product p JOIN rule r ON r.product=p.id
			JOIN cve c USING(cve) WHERE p.name=? AND +p.part=?`, func(r *sql.Rows, _ *struct{}) error {
			var cve string
			var b, d []byte
			if err := r.Scan(&cve, &b, &d); err != nil {
				return err
			}
			text, _, err := feeds.Detail(d)
			if err != nil {
				return err
			}
			text = strings.ToLower(text)
			if slices.ContainsFunc(words, func(p string) bool { return !strings.Contains(text, p) }) {
				return nil
			}
			rs, err := feeds.Ranges(b, cve, "vendor:"+product)
			g[cve] = append(g[cve], rs...)
			return err
		}, n, feeds.VendorPart)
		if err != nil {
			return nil, err
		}
	}
	if cat.Java() {
		// The OpenJDK ranges are more precise than the Oracle JDK list.
		for cve, rs := range g {
			open := slices.DeleteFunc(slices.Clone(rs), func(r version.Rule) bool { return r.CPE != "oracle:openjdk" })
			if len(open) > 0 {
				g[cve] = open
			}
		}
	}
	return g, nil
}

// scope sums up the rules of a CVE that touch a version.
func scope(v string, rs []version.Rule, java bool) (certainty, fixed, latest string) {
	for _, r := range rs {
		c := version.Affects(v, r, java)
		if c == version.No {
			continue
		}
		if c == version.Confirmed {
			certainty = "confirmed"
		} else if certainty == "" {
			certainty = "probable"
		}
		if f := r.ToExc; f != "" && version.Installable(f, v) {
			o := version.Compare(f, fixed, java)
			if fixed == "" || o < 0 || (o == 0 && shorter(f, fixed)) {
				fixed = f
			}
		}
		if u := r.ToInc; u != "" && version.Installable(u, v) {
			o := version.Compare(u, latest, java)
			if latest == "" || o > 0 || (o == 0 && shorter(u, latest)) {
				latest = u
			}
		}
	}
	if fixed != "" {
		latest = ""
	}
	return certainty, fixed, latest
}

// shorter breaks the tie between ways of writing the same version (1.2 and 1.2.0).
func shorter(a, b string) bool {
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b)) < 0
}

// MaxPerHost is how many vulnerabilities of one host are kept: a real one has a few thousand, and one that
// makes them up must not use all the memory. The urgent ones have as much room again.
const MaxPerHost = 20_000

// Machine the finding counts for.
func (h *Finding) Machine() string { return cmp.Or(h.Host, h.Component) }

func limited() func(*Finding) bool {
	n := map[string]int{}
	return func(h *Finding) bool {
		m := h.Machine()
		if n[m] >= 2*MaxPerHost || n[m] >= MaxPerHost && h.Priority > 2 {
			return false
		}
		n[m]++
		return true
	}
}

// MatchAll returns every known vulnerability in every place, most urgent first.
func MatchAll(ctx context.Context, q vault.Querier, t model.All, today string) ([]Finding, error) {
	fs, err := newVulns(ctx, q)
	if err != nil {
		return nil, err
	}
	defer fs.st.Close()
	hosts, out := t.Hosts(), []*Finding{}
	type key struct{ product, version, system string }
	type place struct {
		row                           model.Row
		host, environment, importance string
	}
	rows, decisions := map[key][]place{}, map[string][]model.Decision{}
	for _, d := range t.Decisions {
		decisions[d.CVE] = append(decisions[d.CVE], d)
	}
	for _, f := range t.Inventory {
		if f.Version != "?" {
			k := key{f.Product, f.Version, systemOf(f)}
			host := model.HostOf(f, hosts)
			rows[k] = append(rows[k], place{f, host, t.EnvironmentOf(f, host), t.Cards[host].Importance})
		}
	}
	type known struct {
		rules   map[string][]version.Rule
		notices []feeds.Notice
	}
	room := limited()
	cache := map[string]known{} // by product: many rows only differ in the version
	custom, err := readCustoms(ctx, q)
	if err != nil {
		return nil, err
	}
	order := slices.SortedFunc(maps.Keys(rows), func(a, b key) int { // always the same ones, if a host goes over the limit
		return cmp.Or(strings.Compare(a.product, b.product), strings.Compare(a.version, b.version), strings.Compare(a.system, b.system))
	})
	for _, k := range order {
		fl := rows[k]
		p, has := cache[k.product]
		if !has {
			if p.rules, err = rules(ctx, q, k.product); err != nil {
				return nil, err
			}
			if p.notices, err = custom.of(ctx, q, k.product); err != nil {
				return nil, err
			}
			cache[k.product] = p
		}
		rs, java := p.rules, catalog.Of(k.product).Java()
		own := reaching(k.version, p.notices, java)
		elsewhere := func(x version.Rule) bool { return !x.En(k.system) }
		cves := slices.Collect(maps.Keys(rs))
		for cve := range own {
			if rs[cve] == nil {
				cves = append(cves, cve)
			}
		}
		for _, cve := range cves {
			r := rs[cve]
			if slices.ContainsFunc(r, elsewhere) {
				r = slices.DeleteFunc(slices.Clone(r), elsewhere)
			}
			certainty, fixed, latest := scope(k.version, r, java)
			if certainty == "" {
				// Custom sources add vulnerabilities, but do not change what the official lists say.
				for _, a := range own[cve] {
					r = append(slices.Clone(r), a.Rules...)
				}
				certainty, fixed, latest = scope(k.version, r, java)
				r = nil
			}
			if certainty == "" {
				continue
			}
			base, err := fs.read(ctx, cve)
			if err != nil {
				return nil, err
			}
			base.Kind, base.Product, base.Version = "product", k.product, k.version
			base.Certainty, base.Fixed, base.Latest = certainty, fixed, latest
			if len(own[cve]) == 0 && base.oldEdge() {
				continue
			}
			base.Sources = officialSources(k.version, r, java)
			base.add(own[cve])
			base.add(custom.byCVE[cve])
			// Everything but the host is the same in many installations: it is worked out once for each case.
			cases := map[[2]string]Finding{}
			for _, f := range fl {
				c := [2]string{f.row.Exposure, f.importance}
				h, has := cases[c]
				if !has {
					h = base
					h.Exposure = f.row.Exposure
					h.prioritize(f.importance)
					if k.system != "" && h.ancient(today) {
						h.Priority, h.Reason = 5, msg.T("NVD does not say which versions, and it is more than five years old")
					}
					cases[c] = h
				}
				h.Host, h.Component, h.Environment, h.Seen = f.host, f.row.Component, f.environment, f.row.Seen
				h.decide(decisions[cve], today)
				if room(&h) {
					out = append(out, &h)
				}
			}
		}
	}
	pkg, err := ofPackages(ctx, q, t, fs, custom, decisions, today, room)
	if err != nil {
		return nil, err
	}
	out = append(out, pkg...)
	// Each one takes more than half a KB: they are sorted by reference and copied once.
	slices.SortFunc(out, func(a, b *Finding) int {
		if c := compare(a, b); c != 0 {
			return c
		}
		return cmp.Or(strings.Compare(a.CVE, b.CVE), strings.Compare(a.Product, b.Product),
			strings.Compare(a.Component, b.Component), strings.Compare(a.Version, b.Version), strings.Compare(a.Action, b.Action))
	})
	all := make([]Finding, len(out))
	for i, h := range out {
		all[i], out[i] = *h, nil
	}
	return all, nil
}

// ancient: an old vulnerability that NVD recorded for «all versions», without saying which one fixes it. In a
// program installed today it is almost never still open: it stays visible, but does not compete with what is urgent.
func (h *Finding) ancient(today string) bool {
	d, err := time.Parse(time.DateOnly, today)
	return err == nil && h.Certainty == "probable" && h.Fixed+h.Latest == "" && !h.exploited() &&
		h.Published != "" && h.Published < d.AddDate(-5, 0, 0).Format(time.DateOnly)
}

// oldEdge: the one before version 79 was another program with the same name. NVD recorded its vulnerabilities
// for «all versions», and Microsoft retired it on 2021-03-09.
func (h *Finding) oldEdge() bool {
	return h.Product == "edge" && h.Certainty == "probable" && h.Fixed+h.Latest == "" && h.Published != "" && h.Published < "2021-03-10" &&
		version.Compare(h.Version, "79", false) >= 0
}

// systemOf tells where a program runs, if known. What was entered by hand can be anywhere.
func systemOf(f model.Row) string {
	_, o, _ := strings.Cut(f.Origin, "/")
	if strings.HasPrefix(o, "app/") || strings.HasPrefix(o, "brew/") || f.Product == "macos" {
		return "macos"
	} else if strings.HasPrefix(o, "win/") {
		return "windows"
	}
	return ""
}

// first sorts what is true before what is not.
func first(x, y bool) int {
	if x == y {
		return 0
	} else if x {
		return -1
	}
	return 1
}

func compare(a, b *Finding) int {
	return cmp.Or(cmp.Compare(a.Priority, b.Priority), first(a.exploited(), b.exploited()), first(a.Ransomware, b.Ransomware),
		cmp.Compare(b.EPSS, a.EPSS), cmp.Compare(b.score(), a.score()))
}

// NvdOnly are the products without the second path: CVEs that NVD has not analyzed can be missed.
func NvdOnly(inv []model.Row) []string {
	return products(inv, func(p string) bool {
		c := catalog.Of(p)
		return c.Search == "" && len(c.CPEs) > 0 && !c.Listed
	})
}

// Strange are the versions with letters that no published vulnerability of that product uses, like B34 in
// PostgreSQL. Having no vulnerabilities means nothing there: it may be a typing mistake.
func Strange(ctx context.Context, q vault.Querier, inv []model.Row) (map[int64]bool, error) {
	m, lines := map[int64]bool{}, map[string]map[string]bool{} // lines: those the vulnerabilities of each product use
	for _, f := range inv {
		line := version.Line(f.Version)
		if line == "" || catalog.Of(f.Product).System() || strings.HasPrefix(f.Product, catalog.Unlisted) {
			continue
		}
		used := lines[f.Product]
		if used == nil {
			rs, err := rules(ctx, q, f.Product)
			if err != nil {
				return nil, err
			}
			used = map[string]bool{}
			for _, xs := range rs {
				for _, r := range xs {
					for _, v := range []string{r.Version, r.FromInc, r.FromExc, r.ToInc, r.ToExc} {
						used[version.Line(v)] = true
					}
				}
			}
			lines[f.Product] = used
		}
		if !used[line] {
			m[f.ID] = true
		}
	}
	return m, nil
}

// Coverage counts the known CVEs of each product in the inventory, whether or not they affect its version.
// A zero does not mean it is safe.
func Coverage(ctx context.Context, q vault.Querier, inv []model.Row) (map[string]int, error) {
	n := map[string]int{}
	for _, p := range products(inv, func(p string) bool { return !catalog.Of(p).System() && !strings.HasPrefix(p, catalog.Unlisted) }) {
		rs, err := rules(ctx, q, p)
		if err != nil {
			return nil, err
		}
		n[p] = len(rs)
	}
	return n, nil
}

// products are the distinct ones in the inventory that meet a condition, in order.
func products(inv []model.Row, ok func(string) bool) []string {
	ps := []string{}
	for _, f := range inv {
		ps = append(ps, f.Product)
	}
	slices.Sort(ps)
	return slices.DeleteFunc(slices.Compact(ps), func(p string) bool { return !ok(p) })
}
