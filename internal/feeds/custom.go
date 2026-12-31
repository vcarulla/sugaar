package feeds

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/texts"
	"github.com/vcarulla/sugaar/internal/vault"
	"github.com/vcarulla/sugaar/internal/version"
)

// Custom is a source this installation added. It can only add: it never hides or lowers what the
// official lists say.
type Custom struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Format  string `json:"format"` // csv or csaf
	Address string `json:"address"`
	Time    string `json:"time"`
	Notices int    `json:"notices"`
	Skipped int    `json:"skipped"` // what the file has and could not be understood
}

// Notice is what a custom source says about a CVE.
type Notice struct {
	Source    string
	CVE       string
	Product   string // empty: it applies to the CVE, in any product
	Rules     []version.Rule
	Exploited bool
	CVSS      float64
	Note      string
}

const (
	maxCustom    = 50 << 20
	maxNotices   = 100_000
	maxColumns   = 100
	maxRules     = 300_000 // in total: a short text repeated in many vulnerabilities multiplies
	maxCustoms   = 50
	textLength   = 2000
	maxRowErrors = 5
)

var (
	cveOnly      = regexp.MustCompile(`^CVE-\d{4}-\d{4,19}$`)
	scoreOnly    = regexp.MustCompile(`^[0-9]{1,2}([.,][0-9]{1,3})?$`)
	versionShape = regexp.MustCompile(`^(>=|<=|==|=|>|<)?\s*([0-9A-Za-z][0-9A-Za-z.\-_+~:]*)`)
)

func trim(s string) string { return texts.First(texts.Clean(s), textLength) }

// ReadVersions understands "2.4.49", "< 2.4.50", ">= 2.4.0 < 2.4.50", several separated by "|", "*"
// (all) and the vers format of CSAF ("vers:generic/>=1.0|<2.0").
func ReadVersions(s string) ([]version.Rule, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "*" {
		return []version.Rule{{Version: "*"}}, nil
	}
	wrong := msg.E("the versions «{text}» make no sense", "text", texts.First(s, 60))
	if len(s) > textLength {
		return nil, wrong
	}
	groups := strings.Split(s, "|")
	if x, ok := strings.CutPrefix(s, "vers:"); ok {
		_, x, has := strings.Cut(x, "/")
		if !has {
			return nil, wrong
		}
		groups = joinPairs(strings.Split(x, "|"))
	}
	var rs []version.Rule
	for _, g := range groups {
		r, ok := readRange(strings.TrimSpace(g))
		if !ok {
			return nil, wrong
		}
		rs = append(rs, r)
	}
	return rs, nil
}

// joinPairs: in vers a range is made of consecutive pairs: >=1|<2|>=3|<4.
func joinPairs(parts []string) (groups []string) {
	for i := 0; i < len(parts); i++ {
		g := strings.TrimSpace(parts[i])
		if strings.HasPrefix(g, ">") && i+1 < len(parts) && strings.HasPrefix(strings.TrimSpace(parts[i+1]), "<") {
			i++
			g += " " + strings.TrimSpace(parts[i])
		}
		groups = append(groups, g)
	}
	return groups
}

// readRange understands one version, "*" or limits that apply together: ">= 2.4.0 < 2.4.50".
func readRange(s string) (r version.Rule, ok bool) {
	r.Version = "*"
	if s == "*" {
		return r, true
	}
	for rest := s; rest != ""; {
		m := versionShape.FindStringSubmatch(rest)
		if m == nil || !strings.ContainsFunc(m[2], unicode.IsDigit) {
			return r, false
		}
		var where *string
		switch m[1] {
		case ">=":
			where = &r.FromInc
		case ">":
			where = &r.FromExc
		case "<=":
			where = &r.ToInc
		case "<":
			where = &r.ToExc
		default: // an exact version goes alone
			r.Version = m[2]
			return r, len(m[0]) == len(s)
		}
		if *where != "" {
			return r, false
		}
		*where = m[2]
		rest = strings.TrimLeft(rest[len(m[0]):], " ,")
	}
	return r, s != ""
}

func readYesNo(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "no", "n", "0", "false":
		return false, nil
	case "yes", "y", "x", "1", "true":
		return true, nil
	}
	return false, msg.E("«{text}» is neither yes nor no", "text", texts.First(s, 20))
}

// tally counts what is being generated, to stop before filling the memory: a small file can repeat
// the same thing in thousands of notices.
type tally struct{ notices, rules, letters int }

func (c *tally) add(x Notice) error {
	c.notices++
	c.rules += len(x.Rules)
	c.letters += len(x.CVE) + len(x.Product) + len(x.Note)
	for _, r := range x.Rules {
		c.letters += len(r.CPE) + len(r.Version) + len(r.FromInc) + len(r.FromExc) + len(r.ToInc) + len(r.ToExc)
	}
	switch {
	case c.notices > maxNotices:
		return tooMany()
	case c.rules > maxRules:
		return msg.E("The file has too many version ranges.")
	case c.letters > maxCustom:
		return msg.E("The file repeats too much text in each notice.")
	}
	return nil
}

// ReadSheet reads a CSV, or a JSON list, with cve, product, versions, exploited, cvss and note. If
// there are errors nothing is used: a badly written row is a vulnerability nobody sees.
func ReadSheet(raw []byte) ([]Notice, error) {
	content := strings.TrimPrefix(string(raw), "\ufeff")
	read := csvRows
	if strings.HasPrefix(strings.TrimSpace(content), "[") {
		read = jsonRows
	}
	rows, err := read(content)
	if err != nil {
		return nil, err
	}
	var xs []Notice
	var total tally
	var errs []msg.M
	for _, f := range rows {
		if f.blank() {
			continue
		}
		x, err := f.notice()
		if err != nil {
			place := msg.T("line {n}: {err}", "n", f.n, "err", err)
			if f.item {
				place = msg.T("item {n}: {err}", "n", f.n, "err", err)
			}
			if errs = append(errs, place); len(errs) == maxRowErrors {
				break
			}
			continue
		}
		if err := total.add(x); err != nil {
			return nil, err
		}
		xs = append(xs, x)
	}
	if len(errs) > 0 {
		return nil, msg.E("The file was not used: {list}.", "list", msg.Join("; ", errs...))
	}
	if len(xs) == 0 {
		return nil, msg.E("The file has no rows.")
	}
	return xs, nil
}

// customRow is a notice not interpreted yet, with its place in the file.
type customRow struct {
	n      int
	item   bool // of a JSON list; otherwise, n is a line
	values map[string]string
	err    error
}

func (f customRow) blank() bool {
	for _, v := range f.values {
		if v != "" {
			return false
		}
	}
	return f.err == nil
}

// notice interprets the row.
func (f customRow) notice() (x Notice, err error) {
	if f.err != nil {
		return x, f.err
	}
	value := func(c string) string { return trim(f.values[c]) }
	x = Notice{CVE: strings.ToUpper(value("cve")), Product: value("product"), Note: value("note")}
	if !cveOnly.MatchString(x.CVE) {
		return x, msg.E("«{text}» is not a CVE", "text", texts.First(x.CVE, 30))
	}
	if x.Exploited, err = readYesNo(value("exploited")); err != nil {
		return x, err
	}
	if v := value("versions"); x.Product != "" {
		if x.Rules, err = ReadVersions(v); err != nil {
			return x, err
		}
	} else if v != "" {
		return x, msg.E("there are versions but the product is missing")
	}
	if v := value("cvss"); v != "" {
		// Digits only: otherwise «1e1», «0x1p3» or «+5» would be valid too.
		if x.CVSS, err = strconv.ParseFloat(strings.Replace(v, ",", ".", 1), 64); err != nil || !scoreOnly.MatchString(v) || !score(x.CVSS) {
			return x, msg.E("the CVSS «{text}» is not between 0 and 10", "text", texts.First(v, 20))
		}
	}
	if x.Product == "" && !x.Exploited && x.CVSS == 0 {
		return x, msg.E("it needs a product, or to say it is exploited, or a CVSS")
	}
	return x, nil
}

var customFields = []string{"cve", "product", "versions", "exploited", "cvss", "note"}

func columnName(c string) string {
	if c = strings.ToLower(strings.TrimSpace(c)); c == "version" {
		return "versions"
	}
	return c
}

func tooMany() error {
	return msg.E("Too many rows: the limit is {max}.", "max", maxNotices)
}

func csvRows(text string) ([]customRow, error) {
	heading, _, _ := strings.Cut(text, "\n")
	l := csv.NewReader(strings.NewReader(text))
	for _, s := range ",;\t" {
		if strings.Count(heading, string(s)) > strings.Count(heading, string(l.Comma)) {
			l.Comma = s
		}
	}
	l.FieldsPerRecord = -1
	hdr, err := l.Read()
	if err != nil {
		return nil, msg.E("The file is empty or is not a CSV.")
	}
	if len(hdr) > maxColumns {
		return nil, msg.E("Too many columns: the limit is {max}.", "max", maxColumns)
	}
	for i := range hdr {
		hdr[i] = columnName(hdr[i])
		if hdr[i] != "" && slices.Contains(hdr[:i], hdr[i]) {
			return nil, msg.E("The column «{text}» is repeated.", "text", texts.First(hdr[i], 30))
		}
	}
	if !slices.Contains(hdr, "cve") {
		return nil, msg.E("The column «cve» is missing from the first line.")
	}
	var fs []customRow
	for {
		r, err := l.Read()
		if errors.Is(err, io.EOF) {
			return fs, nil
		}
		if err != nil {
			var e *csv.ParseError
			if errors.As(err, &e) {
				return nil, msg.E("Line {n} has quotes that are misplaced or never closed.", "n", e.Line)
			}
			return nil, err
		}
		n, _ := l.FieldPos(0)
		f := customRow{n: n, values: map[string]string{}}
		for i, v := range r {
			if v = strings.TrimSpace(v); i < len(hdr) {
				f.values[hdr[i]] = v
			} else if v != "" { // an extra comma shifts everything
				f.err = msg.E("it has more columns than the first line")
			}
		}
		if fs = append(fs, f); len(fs) > maxNotices {
			return nil, tooMany()
		}
	}
}

// jsonRows reads a list of objects with the same names as the columns of the sheet.
func jsonRows(text string) ([]customRow, error) {
	wrong := msg.E("The JSON is malformed or is not a list of objects.")
	d := json.NewDecoder(strings.NewReader(text))
	if t, err := d.Token(); err != nil || t != json.Delim('[') {
		return nil, wrong
	}
	// One at a time: that way the row limit applies before filling the memory, and what is not used is not read.
	var fs []customRow
	for d.More() {
		if len(fs) == maxNotices {
			return nil, tooMany()
		}
		var x map[string]json.RawMessage
		if err := d.Decode(&x); err != nil {
			return nil, wrong
		}
		f := customRow{n: len(fs) + 1, item: true, values: map[string]string{}}
		for c, v := range x {
			n := columnName(c)
			if !slices.Contains(customFields, n) || string(v) == "null" {
				continue
			}
			var text string
			switch v[0] {
			case '{', '[':
				f.err = msg.E("«{column}» has to be text", "column", n)
			case '"':
				if err := json.Unmarshal(v, &text); err != nil {
					return nil, wrong
				}
				f.values[n] = text
			default: // number, true or false
				f.values[n] = string(v)
			}
		}
		fs = append(fs, f)
	}
	if _, err := d.Token(); err != nil {
		return nil, wrong
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, msg.E("The JSON has something else after the list.")
	}
	return fs, nil
}

type csafBranch struct {
	Category, Name string
	Product        *csafProduct
	Branches       []csafBranch
}

type csafProduct struct {
	ID   string `json:"product_id"`
	Name string `json:"name"`
	Help struct {
		CPE string `json:"cpe"`
	} `json:"product_identification_helper"`
}

type affectedCSAF struct {
	products []string // ways of naming it
	rules    []version.Rule
	err      error
}

// csafPlace is what a branch says about the products inside it.
type csafPlace struct {
	vendor, name, versions string
	exact                  bool // versions is a single one, not a range
}

// csafTree gathers the products of a notice. Those of a branch inherit its names and ranges: they are
// read only once.
type csafTree struct {
	products map[string]affectedCSAF // by identifier
	ranges   map[string]affectedCSAF // by its text, only with rules and err
	names    map[[2]string]string    // vendor and name -> both together
	total    tally                   // what is kept while going through the products, even if they repeat the identifier
}

func (t *csafTree) add(p csafProduct, at csafPlace) error {
	var a affectedCSAF
	var fresh Notice
	if c := cpeFields(p.Help.CPE); len(c) >= 3 && len(c[0]) == 1 {
		a.products = append(a.products, trim(strings.ToLower(strings.Join(c[:3], ":"))))
		if at.versions == "" && len(c) > 3 && c[3] != "*" && c[3] != "-" && c[3] != "" {
			at.versions, at.exact = trim(c[3]), true
		}
	}
	if at.name != "" {
		a.products = append(a.products, at.name)
		if at.vendor != "" {
			k := [2]string{at.vendor, at.name}
			if t.names[k] == "" {
				t.names[k] = trim(at.vendor + " " + at.name)
				fresh.Product = t.names[k]
			}
			a.products = append(a.products, t.names[k])
		}
	}
	if at.exact {
		a.rules = []version.Rule{{Version: strings.TrimLeft(at.versions, "vV=")}}
	} else {
		l, has := t.ranges[at.versions]
		if !has {
			l.rules, l.err = ReadVersions(at.versions)
			t.ranges[at.versions] = l
			fresh.Rules = l.rules
		}
		a.rules, a.err = l.rules, l.err
	}
	t.products[p.ID] = a
	return t.total.add(fresh)
}

func (t *csafTree) walk(rs []csafBranch, at csafPlace, deep int) error {
	for _, r := range rs {
		in := at
		switch r.Category {
		case "vendor":
			in.vendor = trim(r.Name)
		case "product_name":
			in.name = trim(r.Name)
		case "product_version":
			in.versions, in.exact = trim(r.Name), true
		case "product_version_range":
			in.versions, in.exact = r.Name[:min(len(r.Name), textLength+1)], false // anything longer is rejected
		}
		if r.Product != nil {
			if err := t.add(*r.Product, in); err != nil {
				return err
			}
		}
		if deep < 50 {
			if err := t.walk(r.Branches, in, deep+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// ReadCSAF reads a CSAF 2.0 notice, the format many vendors publish. It also returns how many
// affected products could not be understood.
func ReadCSAF(raw []byte) ([]Notice, int, error) {
	var d struct {
		Document struct {
			Version string `json:"csaf_version"`
			Title   string
		}
		Tree struct {
			Branches      []csafBranch
			FullNames     []csafProduct `json:"full_product_names"`
			Relationships []struct {
				Product csafProduct `json:"full_product_name"`
				Ref     string      `json:"product_reference"`
			} `json:"relationships"`
		} `json:"product_tree"`
		Vulnerabilities []struct {
			CVE   string
			Title string
			Notes []struct{ Category, Text string }
			State struct {
				Affected []string `json:"known_affected"`
				First    []string `json:"first_affected"`
				Last     []string `json:"last_affected"`
			} `json:"product_status"`
			Scores []struct {
				V3 struct {
					Score float64 `json:"baseScore"`
				} `json:"cvss_v3"`
				V4 struct {
					Score float64 `json:"baseScore"`
				} `json:"cvss_v4"`
			}
			Threats []struct{ Category, Details string }
		}
	}
	if err := json.Unmarshal(raw, &d); err != nil || !strings.HasPrefix(d.Document.Version, "2.") {
		return nil, 0, msg.E("The file is not a CSAF 2.0 notice.")
	}
	tree := csafTree{products: map[string]affectedCSAF{}, ranges: map[string]affectedCSAF{}, names: map[[2]string]string{}}
	if err := tree.walk(d.Tree.Branches, csafPlace{}, 0); err != nil {
		return nil, 0, err
	}
	for _, p := range d.Tree.FullNames {
		if err := tree.add(p, csafPlace{}); err != nil {
			return nil, 0, err
		}
	}
	for _, r := range d.Tree.Relationships {
		if a, has := tree.products[r.Ref]; has {
			tree.products[r.Product.ID] = a // the component, installed inside another product
		}
	}
	var xs []Notice
	var total tally
	skipped := 0
	for _, v := range d.Vulnerabilities {
		cve := strings.ToUpper(v.CVE)
		if !cveOnly.MatchString(cve) {
			skipped++ // without a CVE it cannot be matched
			continue
		}
		base := Notice{CVE: cve, Note: cmp.Or(v.Title, d.Document.Title)}
		for _, n := range v.Notes {
			if n.Category == "description" || n.Category == "summary" {
				base.Note = n.Text
				break
			}
		}
		base.Note = trim(base.Note)
		for _, s := range v.Scores {
			if n := max(s.V3.Score, s.V4.Score); n <= 10 {
				base.CVSS = max(base.CVSS, n)
			}
		}
		ids := slices.Concat(v.State.Affected, v.State.First, v.State.Last)
		slices.Sort(ids)
		for _, id := range slices.Compact(ids) {
			a, has := tree.products[id]
			if !has || len(a.products) == 0 || a.err != nil {
				skipped++
				continue
			}
			for _, p := range a.products {
				x := base
				x.Product, x.Rules = p, a.rules
				if err := total.add(x); err != nil {
					return nil, 0, err
				}
				xs = append(xs, x)
			}
		}
	}
	if len(xs) == 0 {
		return nil, skipped, msg.E("The notice does not say which products are affected in a way that can be compared.")
	}
	return xs, skipped, nil
}

func readCustom(format string, raw []byte) ([]Notice, int, error) {
	if format == "csaf" {
		return ReadCSAF(raw)
	}
	xs, err := ReadSheet(raw)
	return xs, 0, err
}

// Customs lists the custom sources there are.
func Customs(ctx context.Context, q vault.Querier) ([]Custom, error) {
	return vault.Read(ctx, q, `SELECT id, name, format, address, time, skipped, (SELECT count(*) FROM notice WHERE source=custom.id)
		FROM custom ORDER BY name`, func(r *sql.Rows, p *Custom) error {
		return r.Scan(&p.ID, &p.Name, &p.Format, &p.Address, &p.Time, &p.Skipped, &p.Notices)
	})
}

// Notices of all the custom sources.
func Notices(ctx context.Context, q vault.Querier) ([]Notice, error) {
	return readNotices(ctx, q, "ORDER BY p.name, a.cve")
}

func readNotices(ctx context.Context, q vault.Querier, which string, args ...any) ([]Notice, error) {
	return vault.Read(ctx, q, "SELECT p.name, a.cve, a.product, a.rules, a.exploited, a.cvss, a.note FROM notice a JOIN custom p ON p.id=a.source "+which,
		func(r *sql.Rows, a *Notice) error {
			var rs string
			if err := r.Scan(&a.Source, &a.CVE, &a.Product, &rs, &a.Exploited, &a.CVSS, &a.Note); err != nil {
				return err
			}
			return json.Unmarshal([]byte(rs), &a.Rules)
		}, args...)
}

// PrepareCustom checks and completes a new source. If it has an address, it downloads it: that can
// take a while, so it goes outside the transaction.
func PrepareCustom(ctx context.Context, p *Custom, raw []byte) ([]Notice, error) {
	p.Name, p.Address = trim(p.Name), strings.TrimSpace(p.Address)
	if n := len([]rune(p.Name)); n < 2 || n > 60 {
		return nil, msg.E("The name has to have between 2 and 60 letters.")
	}
	for _, x := range []string{"NVD", "KEV", "EPSS", "CISA", "Vendor", "Fabricante", "Ubuntu", "Debian", "Microsoft"} {
		if catalog.Key(p.Name) == catalog.Key(x) {
			return nil, msg.E("That name belongs to an official source: choose another one, so they are not confused.")
		}
	}
	if p.Format != "csv" && p.Format != "csaf" {
		return nil, msg.E("Choose the format of the source.")
	}
	if p.Address != "" {
		if err := ValidateAddress(p.Address, false); err != nil {
			return nil, err
		}
		short, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		var err error
		if raw, _, err = try(context.WithValue(short, capKey{}, int64(maxCustom)), p.Address); err != nil {
			switch {
			case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF), errors.Is(err, syscall.ECONNRESET):
				err = msg.E("the connection was cut halfway")
			case errors.Is(err, context.DeadlineExceeded):
				err = msg.E("it took too long")
			}
			return nil, msg.E("Could not download it: {err}. Nothing was saved, so you can try again.", "err", err)
		}
	}
	if len(raw) > maxCustom {
		return nil, msg.E("The file is too big.")
	}
	xs, skipped, err := readCustom(p.Format, raw)
	p.Skipped = skipped
	return xs, err
}

// SaveCustom creates the source, or replaces its notices if it already has an ID.
func SaveCustom(ctx context.Context, tx *sql.Tx, p *Custom, xs []Notice) error {
	at := time.Now().Format(time.RFC3339)
	if p.ID == 0 {
		var n, same int
		if err := tx.QueryRowContext(ctx, "SELECT count(*), coalesce(sum(lower(name)=lower(?)), 0) FROM custom", p.Name).Scan(&n, &same); err != nil {
			return err
		}
		if same > 0 {
			return msg.E("There is already a source with that name.")
		}
		if n >= maxCustoms {
			return msg.E("There are too many custom sources.")
		}
		if err := tx.QueryRowContext(ctx, "INSERT INTO custom(name, format, address, time, skipped) VALUES(?,?,?,?,?) RETURNING id",
			p.Name, p.Format, p.Address, at, p.Skipped).Scan(&p.ID); err != nil {
			return err
		}
	} else if _, err := tx.ExecContext(ctx, "UPDATE custom SET time=?, skipped=? WHERE id=?", at, p.Skipped, p.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM notice WHERE source=?", p.ID); err != nil {
		return err
	}
	return insert(ctx, tx, "INSERT INTO notice VALUES(?,?,?,?,?,?,?)", func(put func(...any) error) error {
		for _, x := range xs {
			rs, err := json.Marshal(x.Rules)
			if err != nil {
				return err
			}
			if err := put(p.ID, x.CVE, x.Product, string(rs), x.Exploited, x.CVSS, x.Note); err != nil {
				return err
			}
		}
		return nil
	})
}

// Difference between what a source already had and what it brings.
type Difference struct {
	Before, Missing, Added, Exploited int // by vulnerability and product
	RangesBefore, RangesMissing       int // and by each version it names
}

// Compare counts by vulnerability and product, so a change in the note does not look like another
// notice. For what is missing it also looks at the versions: shrinking the range hides as much as
// deleting the notice.
func Compare(ctx context.Context, q vault.Querier, id int64, xs []Notice) (d Difference, err error) {
	key := func(a Notice) string { return a.CVE + "\n" + a.Product }
	before := map[string]bool{}   // whether it was listed as exploited
	ranges := map[string]string{} // with its versions, and which vulnerability and product it belongs to
	_, err = vault.Read(ctx, q, "SELECT cve, product, exploited, rules FROM notice WHERE source=?", func(r *sql.Rows, a *Notice) error {
		var rules string
		if err := r.Scan(&a.CVE, &a.Product, &a.Exploited, &rules); err != nil {
			return err
		}
		k := key(*a)
		before[k] = before[k] || a.Exploited
		ranges[k+"\n"+rules] = k
		return nil
	}, id)
	if err != nil {
		return d, err
	}
	d.Before, d.RangesBefore = len(before), len(ranges)
	now := map[string]bool{}
	for _, x := range xs {
		k := key(x)
		now[k] = now[k] || x.Exploited
		rules, err := json.Marshal(x.Rules)
		if err != nil {
			return d, err
		}
		delete(ranges, k+"\n"+string(rules))
	}
	// Both counts are needed: repeating a vulnerability with many ranges would cover the loss of the rest
	// in one, and losing almost all the ranges of a few vulnerabilities would go unnoticed in the other.
	missing := map[string]bool{}
	for _, k := range ranges {
		missing[k] = true
	}
	d.Missing, d.RangesMissing = len(missing), len(ranges)
	for k, exploited := range now {
		if _, has := before[k]; !has {
			d.Added++
		}
		if exploited && !before[k] {
			d.Exploited++
		}
	}
	return d, nil
}

// SameNotices tells whether a source already has exactly that.
func SameNotices(ctx context.Context, q vault.Querier, p Custom, xs []Notice) (bool, error) {
	stored, err := readNotices(ctx, q, "WHERE p.id=?", p.ID)
	if err != nil {
		return false, err
	}
	if len(stored) != len(xs) {
		return false, nil
	}
	keys := func(xs []Notice) []string {
		ks := make([]string, len(xs))
		for i, x := range xs {
			x.Source = ""
			b, _ := json.Marshal(x)
			ks[i] = string(b)
		}
		slices.Sort(ks)
		return ks
	}
	return slices.Equal(keys(stored), keys(xs)), nil
}

// RemoveCustom returns the name of what it removed.
func RemoveCustom(ctx context.Context, tx *sql.Tx, id int64) (name string, err error) {
	if _, err = tx.ExecContext(ctx, "DELETE FROM notice WHERE source=?", id); err != nil {
		return "", err
	}
	err = tx.QueryRowContext(ctx, "DELETE FROM custom WHERE id=? RETURNING name", id).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", msg.E("That source is no longer there.")
	}
	return name, err
}

// customTasks downloads once a day the ones that have an address.
func customTasks(b *vault.Vault, ps []Custom) (ts []task) {
	for _, p := range ps {
		if p.Address == "" {
			continue
		}
		key := "custom:" + strconv.FormatInt(p.ID, 10)
		ts = append(ts, simple(key, eachDay, func(ctx context.Context) (int, error) {
			return updateCustom(ctx, b, p, key)
		}))
	}
	return ts
}

func updateCustom(ctx context.Context, b *vault.Vault, p Custom, key string) (int, error) {
	// Someone else's site cannot fill the memory or delay the other lists.
	short, cancel := context.WithTimeout(context.WithValue(ctx, capKey{}, int64(maxCustom)), 2*time.Minute)
	defer cancel()
	raw, err := bring(short, p.Address)
	if err != nil {
		return 0, err
	}
	if len(raw) > maxCustom {
		return 0, msg.E("The file is too big.")
	}
	xs, skipped, err := readCustom(p.Format, raw)
	if err != nil {
		return 0, err
	}
	d, err := Compare(ctx, b, p.ID, xs)
	if err != nil {
		return 0, err
	}
	// All of them are checked: whoever accepts it has to see every reason.
	rev := reviewing(ctx, p.Address)
	if err := cmp.Or(halt(rev, d.Missing, d.Before, 10, 0.5,
		msg.T("{n} of {total} notices would disappear or change versions", "n", d.Missing, "total", d.Before)),
		halt(rev, d.RangesMissing, d.RangesBefore, 10, 0.5,
			msg.T("{n} of {total} version ranges would disappear", "n", d.RangesMissing, "total", d.RangesBefore)),
		halt(rev, d.Added, d.Before, 50, 1,
			msg.T("{n} new notices would appear, where there were {total}", "n", d.Added, "total", d.Before)),
		halt(rev, d.Exploited, d.Before, 20, 0.2,
			msg.T("{n} notices would start saying that the vulnerability is exploited, where there were {total} notices", "n", d.Exploited, "total", d.Before))); err != nil {
		return 0, err
	}
	p.Skipped = skipped
	err = b.Tx(ctx, func(tx *sql.Tx) error {
		if n, err := count(ctx, tx, "SELECT count(*) FROM custom WHERE id=?", p.ID); err != nil || n == 0 {
			return err // it was removed while downloading
		}
		return SaveCustom(ctx, tx, &p, xs)
	})
	if err != nil {
		return 0, err
	}
	used(ctx, p.Address, len(xs))
	return len(xs), vault.Stamp(ctx, b.Sources, key, "")
}
