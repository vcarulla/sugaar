package feeds

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/vault"
)

// Suggestion of a product for the search box.
type Suggestion struct {
	Product string `json:"product"` // what is stored in the inventory
	Name    string `json:"name"`
	Vendor  string `json:"vendor"`
	CVEs    int    `json:"cves"`
	Kind    string `json:"kind"` // catalog, own, nvd, host (hardware) or declared (by the vendor)
	points  float64
}

const maxSuggestions = 12

var separators = strings.NewReplacer(`\`, "", "_", " ", "%3a", ":")

// readable turns "http_server" into "Http Server".
func readable(s string) string {
	words := strings.Fields(separators.Replace(s))
	for i, p := range words {
		r, n := utf8.DecodeRuneInString(p)
		words[i] = string(unicode.ToUpper(r)) + p[n:]
	}
	return strings.Join(words, " ")
}

// Name to show for a product of the inventory.
func Name(ctx context.Context, q vault.Querier, product string) (string, error) {
	if s, ok := strings.CutPrefix(product, catalog.Unlisted); ok {
		return s, nil
	}
	if !catalog.Of(product).Listed {
		return product, nil
	}
	var e string
	err := q.QueryRowContext(ctx, "SELECT coalesce(min(label), '') FROM known WHERE kind='cpe' AND value=?", product).Scan(&e)
	if e == "" {
		c := strings.SplitN(product, ":", 3)
		e = readable(c[2])
		if f := readable(c[1]); !strings.HasPrefix(strings.ToLower(e), strings.ToLower(f)) && len(f) < 25 {
			e = f + " " + e // "Server" alone says nothing
		}
	}
	return e, err
}

type found struct {
	part, vendor, name, key, label string
	cves                           int
}

// Search suggests products while typing. Everything is worked out on this computer.
func Search(ctx context.Context, q vault.Querier, text string) ([]Suggestion, error) {
	words := strings.Fields(strings.ToLower(strings.ReplaceAll(text, "_", " ")))
	out := []Suggestion{}
	if len(strings.Join(words, "")) < 2 || len(text) > 100 {
		return out, nil
	}
	words = words[:min(len(words), 6)]
	joined := catalog.Key(text)
	for _, n := range catalog.Names() {
		if !slices.ContainsFunc(words, func(p string) bool { return !strings.Contains(n, p) }) {
			s := Suggestion{Product: n, Name: n, Kind: "catalog", points: 8 + similar(catalog.Key(n), joined)}
			if catalog.Of(n).Own {
				s.Kind = "own"
			}
			out = append(out, s)
		}
	}
	// Each word has to be in the vendor, the name or the proper name.
	// Few products have a proper name: those are looked up apart, instead of asking for the name of each one.
	var plain, named []string
	var args []any
	for i, p := range words {
		plain = append(plain, fmt.Sprintf("instr(vendor||' '||name, ?%d)>0", i+1))
		named = append(named, fmt.Sprintf("instr(p.vendor||' '||p.name||' '||lower(k.label), ?%d)>0", i+1))
		args = append(args, p)
	}
	xs, err := vault.Read(ctx, q, `WITH proper AS MATERIALIZED (SELECT substr(value, 1, 1) part, substr(value, 3, instr(substr(value, 3), ':')-1) vendor,
			substr(value, 3+instr(substr(value, 3), ':')) name, min(label) label FROM known WHERE kind='cpe' GROUP BY value),
		chosen AS (SELECT id FROM product WHERE `+strings.Join(plain, " AND ")+`
			UNION SELECT p.id FROM proper k CROSS JOIN product p USING(part, vendor, name) WHERE `+strings.Join(named, " AND ")+`)
		SELECT p.part, p.vendor, p.name, p.key, coalesce(k.label, ''), p.cves FROM chosen JOIN product p USING(id)
		LEFT JOIN proper k USING(part, vendor, name) ORDER BY p.cves DESC, p.id LIMIT 2000`, func(r *sql.Rows, e *found) error {
		return r.Scan(&e.part, &e.vendor, &e.name, &e.key, &e.label, &e.cves)
	}, args...)
	if err != nil {
		return nil, err
	}
	places := map[string]int{} // catalog product -> place in the output
	for i, s := range out {
		places[s.Product] = i
	}
	// What NVD has goes first: what the vendor declared only helps if it is not the same.
	slices.SortStableFunc(xs, func(a, b found) int { return cmp.Compare(isDeclared(a.part), isDeclared(b.part)) })
	vendors := map[string][]string{} // key of the name -> vendors already suggested
	has := map[string]bool{}
	for _, e := range xs {
		points := max(similar(e.key, joined), similar(catalog.Key(e.vendor+e.name), joined), similar(catalog.Key(e.label), joined))
		if n := catalog.ByCPE(e.part + ":" + e.vendor + ":" + e.name); n != "" {
			i, already := places[n]
			if !already {
				i = len(out)
				places[n] = i
				out = append(out, Suggestion{Product: n, Name: n, Kind: "catalog"})
			}
			s := &out[i]
			s.points = max(s.points, 8+points)
			if e.cves > s.CVEs {
				s.CVEs, s.Vendor = e.cves, readable(e.vendor)
			}
			continue
		}
		if e.vendor == "" || strings.Contains(e.vendor, ":") {
			continue
		}
		s := Suggestion{Product: e.part + ":" + e.vendor + ":" + e.name, Name: cmp.Or(e.label, readable(e.name)),
			Vendor: readable(e.vendor), CVEs: e.cves, Kind: "nvd", points: math.Log2(float64(e.cves+1)) + points}
		switch e.part {
		case "h":
			s.Kind, s.points = "host", s.points-1
		case VendorPart:
			s.Kind, s.points = "declared", s.points-2
			if slices.ContainsFunc(vendors[e.key], func(f string) bool { return sameVendor(f, e.vendor) }) {
				continue
			}
		default:
			// The same product listed as a program and as a system: they are evaluated together.
			k := e.vendor + ":" + e.name
			if has[k] {
				continue
			}
			has[k] = true
		}
		for _, k := range []string{e.key, catalog.Key(e.vendor) + e.key} {
			vendors[k] = append(vendors[k], e.vendor)
		}
		out = append(out, s)
	}
	slices.SortStableFunc(out, func(a, b Suggestion) int {
		return cmp.Or(cmp.Compare(b.points, a.points), strings.Compare(a.Product, b.Product))
	})
	return out[:min(len(out), maxSuggestions)], nil
}

func isDeclared(part string) int {
	if part == VendorPart {
		return 1
	}
	return 0
}

func similar(key, text string) float64 {
	switch {
	case key == "" || text == "":
		return 0
	case key == text:
		return 8
	case strings.HasPrefix(key, text):
		return 3
	}
	return 0
}

// sameVendor: "apache" and "apache software foundation", "github" and "GitHub, Inc.".
func sameVendor(a, b string) bool {
	a, b = catalog.Key(a), catalog.Key(b)
	return len(a) > 1 && len(b) > 1 && (strings.HasPrefix(a, b) || strings.HasPrefix(b, a))
}

// Declareds finds how the vendor named an NVD product, in the CVEs not analyzed yet. It only joins
// them if both the vendor and the name match.
func Declareds(ctx context.Context, q vault.Querier, cpe string) ([]int64, error) {
	vendor, name, _ := strings.Cut(cpe, ":")
	f, n := catalog.Key(vendor), catalog.Key(name)
	if n == "" {
		return nil, nil
	}
	type row struct {
		id     int64
		vendor string
	}
	xs, err := vault.Read(ctx, q, "SELECT id, vendor FROM product WHERE key IN (?, ?) AND +part=?",
		func(r *sql.Rows, x *row) error { return r.Scan(&x.id, &x.vendor) }, n, f+n, VendorPart)
	var ids []int64
	for _, x := range xs {
		if sameVendor(vendor, x.vendor) {
			ids = append(ids, x.id)
		}
	}
	return ids, err
}

// Linkable looks for a product that can be evaluated and has the same name as one entered by hand.
func Linkable(ctx context.Context, q vault.Querier, product string) (string, error) {
	c := catalog.Key(strings.TrimPrefix(product, catalog.Unlisted))
	if c == "" {
		return "", nil
	}
	if n := catalog.Common(c); n != "" {
		return n, nil
	}
	for _, n := range catalog.Names() {
		if catalog.Key(n) == c {
			return n, nil
		}
	}
	xs, err := vault.Read(ctx, q, `SELECT part||':'||vendor||':'||name FROM product WHERE key=? AND vendor<>''
		AND instr(vendor, ':')=0 ORDER BY part='f', cves DESC LIMIT 1`, scanText, c)
	if err != nil || len(xs) == 0 {
		return "", err
	}
	return cmp.Or(catalog.ByCPE(xs[0]), xs[0]), nil
}

// Recognize looks up an installed program by its name, and requires the vendor to match some hint
// too. Empty if it is not there or it is not certain.
func Recognize(ctx context.Context, q vault.Querier, names, hints []string) (string, error) {
	keys := map[string]bool{}
	for _, n := range names {
		c := catalog.Key(n)
		keys[c] = true
		for _, p := range hints { // "Google Chrome" is listed as "chrome"
			if s, has := strings.CutPrefix(c, catalog.Key(p)); has {
				keys[s] = true
			}
		}
	}
	delete(keys, "")
	type candidate struct {
		product, vendor string
		cves            int
	}
	var all []candidate
	for c := range keys {
		xs, err := vault.Read(ctx, q, `SELECT part||':'||vendor||':'||name, vendor, cves FROM product
			WHERE key=? AND part<>'h' AND vendor<>'' AND instr(vendor, ':')=0`,
			func(r *sql.Rows, x *candidate) error { return r.Scan(&x.product, &x.vendor, &x.cves) }, c)
		if err != nil {
			return "", err
		}
		all = append(all, xs...)
	}
	slices.SortFunc(all, func(a, b candidate) int { // what NVD analyzed first, then the most mentioned
		return cmp.Or(cmp.Compare(isDeclared(a.product[:1]), isDeclared(b.product[:1])), cmp.Compare(b.cves, a.cves), strings.Compare(a.product, b.product))
	})
	for _, x := range all {
		// The names vendors declare can contain anything: one that cannot be stored is no use.
		if !catalog.Valid(x.product) || len(x.product) > 500 || strings.Join(strings.Fields(x.product), " ") != x.product {
			continue
		}
		if slices.ContainsFunc(hints, func(p string) bool { return owner(p, x.vendor) || owner(x.vendor, p) }) {
			return cmp.Or(catalog.ByCPE(x.product), x.product), nil
		}
	}
	return "", nil
}

// owner: the same name, or one followed by another word: "aria2" and "aria2_project". Starting the
// same is not enough: "codex" is not "codexnotes".
func owner(short, long string) bool {
	c, l := []rune(catalog.Key(short)), []rune(strings.ToLower(long))
	n := 0
	for i, r := range l {
		if n == len(c) {
			return n > 2 && !unicode.IsLetter(r) && !unicode.IsDigit(r) || n > 0 && catalog.Key(string(l[i:])) == ""
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			if r != c[n] {
				return false
			}
			n++
		}
	}
	return n > 0 && n == len(c)
}
