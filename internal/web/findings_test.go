package web

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vcarulla/sugaar/internal/match"
	"github.com/vcarulla/sugaar/internal/msg"
)

func number(x float64) *float64 { return &x }

// invented gives n findings on many hosts, in the order the program uses.
func invented(n int) []match.Finding {
	hs := make([]match.Finding, n)
	for i := range hs {
		h := match.Finding{CVE: fmt.Sprintf("CVE-2026-%d", 1000+i%(n/3+1)), Kind: "product", Product: fmt.Sprint("p", i%40), Version: "1." + fmt.Sprint(i%7), Host: fmt.Sprint("h", i%50),
			Environment: []string{"", "Home", "Office"}[i%3], Exposure: []string{"internal", "internet", "unknown"}[i%3], Priority: 1 + i*5/n, EPSS: float64(i%100) / 100,
			CVSS: number(float64(i%101) / 10), Published: fmt.Sprintf("20%02d-01-01", i%27), Fixed: fmt.Sprint("1.", i%30)}
		h.Component = h.Host
		if i%4 == 0 {
			h.Kind, h.Action, h.CVSS = "pkg", "update", nil
		}
		if i%9 == 0 {
			h.KEV = "2026-01-01"
		}
		if i%11 == 0 {
			h.Decision = "mitigated: x"
		}
		if i%13 == 0 && h.Decision == "" {
			h.Reopened = &match.Reopened{ID: int64(i), By: msg.T("it is now known to be exploited")}
		}
		hs[i] = h
	}
	return hs
}

// The totals are the ones the page used to count by itself, one by one.
func TestCounts(t *testing.T) {
	hs := invented(3000)
	p := newPicture(hs)
	unique := func(is func(match.Finding) bool) int {
		m := map[string]bool{}
		for _, h := range hs {
			if h.Decision == "" && is(h) {
				m[h.CVE] = true
			}
		}
		return len(m)
	}
	all := func(match.Finding) bool { return true }
	want := counts{Total: unique(all), Urgent: unique(func(h match.Finding) bool { return h.Priority <= 3 }), KEV: unique(func(h match.Finding) bool { return h.KEV != "" }),
		Reopened: unique(func(h match.Finding) bool { return h.Reopened != nil }), Products: unique(func(h match.Finding) bool { return h.Kind == "product" }),
		Packages: unique(func(h match.Finding) bool { return h.Kind == "pkg" })}
	for i := range want.Priority {
		want.Priority[i] = unique(func(h match.Finding) bool { return h.Priority == i+1 })
	}
	none := map[string]bool{}
	for _, h := range hs {
		if h.Kind == "pkg" && h.CVSS == nil {
			none[h.CVE] = true
		}
	}
	want.Unscored = len(none)
	if p.counts != want {
		t.Errorf("%+v\n%+v", p.counts, want)
	}
	for _, host := range []string{"h0", "h7"} {
		patches := map[string]bool{}
		worst := 9
		for _, h := range hs {
			if h.Host == host && h.Decision == "" {
				worst = min(worst, h.Priority)
				if h.Action == "update" {
					patches[h.Component+"|"+h.Product] = true
				}
			}
		}
		if c := p.hosts[host]; c.CVEs != unique(func(h match.Finding) bool { return h.Host == host }) || c.Patches != len(patches) || c.Priority != worst {
			t.Error(host, c)
		}
	}
	r := rowKey{"p1", "1.1", "h1", "Home"}
	if c := p.rows[r]; c.CVEs == 0 || c.CVEs != unique(func(h match.Finding) bool {
		return (rowKey{h.Product, h.Version, h.Component, h.Environment}) == r
	}) {
		t.Error(c)
	}
	if len(p.cloud) == 0 || len(p.cloud) > want.Total {
		t.Error(len(p.cloud))
	}
}

func TestFilters(t *testing.T) {
	hs := invented(3000)
	p := newPicture(hs)
	for _, h := range hs {
		p.names[h.Product] = strings.ToUpper(h.Product)
	}
	p.texts = map[string]string{"CVE-2026-1005": "cwe-79 a cross-site thing"}
	var lock sync.Mutex
	run := func(q string) ([]match.Finding, result) {
		v, err := url.ParseQuery(q)
		if err != nil {
			t.Fatal(err)
		}
		r, err := p.filter(t.Context(), nil, v, &lock)
		if err != nil {
			t.Fatal(err)
		}
		out := []match.Finding{}
		for _, i := range r.chosen {
			out = append(out, hs[i])
		}
		return out, r
	}
	for q, is := range map[string]func(match.Finding) bool{
		"":             func(h match.Finding) bool { return h.Decision == "" },
		"decided=1":    func(match.Finding) bool { return true },
		"p=2&kind=pkg": func(h match.Finding) bool { return h.Decision == "" && h.Priority == 2 && h.Kind == "pkg" },
		"host=h7&env=Home&exposure=internet": func(h match.Finding) bool {
			return h.Decision == "" && h.Host == "h7" && h.Environment == "Home" && h.Exposure == "internet"
		},
		"severity=none":        func(h match.Finding) bool { return h.Decision == "" && h.CVSS == nil },
		"severity=critical":    func(h match.Finding) bool { return h.Decision == "" && h.CVSS != nil && *h.CVSS >= 9 },
		"kev=1&reopened=1":     func(h match.Finding) bool { return h.Decision == "" && h.KEV != "" && h.Reopened != nil },
		"t=CROSS-site":         func(h match.Finding) bool { return h.Decision == "" && h.CVE == "CVE-2026-1005" },
		"product=p3&t=+cve-20": func(h match.Finding) bool { return h.Decision == "" && h.Product == "p3" },
		"p=9":                  func(match.Finding) bool { return false },
		"p=%27+OR+1%3D1":       func(match.Finding) bool { return false },
	} {
		want, cves := []match.Finding{}, map[string]bool{}
		for _, h := range hs {
			if is(h) {
				want = append(want, h)
				cves[h.CVE] = true
			}
		}
		got, r := run(q)
		if len(got) != len(want) || r.unique != len(cves) || len(want) > 0 && (got[0].CVE != want[0].CVE || got[len(got)-1].Host != want[len(want)-1].Host) {
			t.Errorf("%s: %d instead of %d", q, len(got), len(want))
		}
	}
	for by, f := range order {
		for _, d := range []string{"", "1"} {
			got, _ := run("o=" + by + "&d=" + d)
			if len(got) < 2000 || !slices.IsSortedFunc(got, func(a, b match.Finding) int {
				if d != "" {
					a, b = b, a
				}
				return f(p, &a, &b)
			}) {
				t.Error("badly sorted by", by, d)
			}
		}
	}
	if a, _ := run("o=invented"); a[0].CVE != func() string { b, _ := run(""); return b[0].CVE }() {
		t.Error("an unknown column changed the order")
	}
}

func TestNatural(t *testing.T) {
	want := []string{"", "1.9", "1.10", "1.10.1", "apache", "Nginx", "nginx 2", "nginx 10", "ñandú"}
	got := slices.Clone(want)
	slices.Reverse(got)
	slices.SortFunc(got, natural)
	if !slices.Equal(got, want) {
		t.Error(got)
	}
	if natural("CVE-2026-0999", "CVE-2026-10000") >= 0 || natural("99999999999999999999998", "99999999999999999999999") >= 0 {
		t.Error("large numbers")
	}
}

func TestSlices(t *testing.T) {
	xs := []int32{0, 1, 2, 3, 4}
	for _, x := range []struct{ page, size, first, n, now, pages int }{{1, 2, 0, 2, 1, 3}, {3, 2, 4, 1, 3, 3}, {99, 2, 4, 1, 3, 3}, {-5, 2, 0, 2, 1, 3}, {0, 5, 0, 5, 1, 1}, {1, 100, 0, 5, 1, 1}} {
		got, now, pages := slice(xs, x.page, x.size)
		if len(got) != x.n || int(got[0]) != x.first || now != x.now || pages != x.pages {
			t.Error(x, got, now, pages)
		}
	}
	if got, now, pages := slice(nil, 3, 10); len(got) != 0 || now != 1 || pages != 1 {
		t.Error("empty", got, now, pages)
	}
}

// With a real server: pages, choosing them all, exporting, the card, and nothing old after a change.
func TestFindingsByPage(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	c.expect(200, "POST", "/api/inventory", `{"row":{"product":"unlisted:My Program","version":"1","component":"h1","environment":"HOME","exposure":"internet","seen":"2026-01-01","note":"","origin":""}}`)
	load := func(name string, from, n int) {
		x := "cve,product,note\n"
		for i := range n {
			x += fmt.Sprintf("CVE-2026-%d,My Program,number %d\n", from+i, i)
		}
		b, _ := json.Marshal(map[string]string{"name": name, "format": "csv", "text": x})
		e := c.expect(409, "POST", "/api/sources/custom", string(b))
		b, _ = json.Marshal(map[string]any{"name": name, "format": "csv", "text": x, "accept": e["confirm"].(map[string]any)["fingerprint"]})
		c.expect(200, "POST", "/api/sources/custom", string(b))
	}
	load("One", 10000, 120)
	get := func(path string) map[string]any { t.Helper(); return c.expect(200, "GET", "/api/"+path, "") }
	first, last := get("findings"), get("findings?page=99")
	if first["total"] != 120.0 || first["pages"] != 3.0 || len(first["rows"].([]any)) != 50 || last["page"] != 3.0 || len(last["rows"].([]any)) != 20 {
		t.Fatal(first["total"], first["pages"], last["page"])
	}
	c.expect(200, "POST", "/api/settings/view", `{"summary":5,"findings":0,"tables":0,"period":"90","theme":"dark","picture":true}`)
	if x := get("findings"); len(x["rows"].([]any)) != 120 {
		t.Error("all of them:", len(x["rows"].([]any)))
	}
	if x := get("findings?t=cve-2026-1000&o=cve&d=1"); x["total"] != 10.0 || x["rows"].([]any)[0].(map[string]any)["cve"] != "CVE-2026-10009" {
		t.Error(x["total"])
	}
	state := c.expect(200, "GET", "/api/state", "")
	if state["findings"] != nil || state["counts"].(map[string]any)["total"] != 120.0 || state["inventory"].([]any)[0].(map[string]any)["cves"] != 120.0 {
		t.Error("state", state["counts"])
	}
	if x := get("host?host=h1"); len(x["rows"].([]any)) != 120 {
		t.Error("host")
	}

	// Deciding on all those in a filter, with what each one had when it was chosen.
	keys := get("findings/keys?t=cve-2026-1000")["rows"].([]any)
	if v := keys[0].(map[string]any)["view"]; len(keys) != 10 || v != `{"exploited":false,"exposed":["unlisted:My Program|h1"]}` {
		t.Fatal(len(keys), v)
	}
	b, _ := json.Marshal(keys)
	e := c.expect(200, "POST", "/api/decisions/batch", `{"action":"decide","state":"not_applicable","reason":"x","date":"2026-01-01","expires":"","selected":`+string(b)+`}`)
	if e["counts"].(map[string]any)["total"] != 110.0 || get("findings")["total"] != 110.0 || get("findings?decided=1")["total"] != 120.0 || len(get("findings/keys?decided=1")["rows"].([]any)) != 110 {
		t.Error("the decisions were not noticed", e["counts"])
	}
	x := get("vulnerability?cve=CVE-2026-10000")
	if d := x["findings"].([]any)[0].(map[string]any)["decision"]; d != "not_applicable: x" || x["detail"] == nil || x["views"].(map[string]any)["*"] == nil || x["views"].(map[string]any)["h1"] == nil {
		t.Error(x)
	}
	if x := get("vulnerability?cve=CVE-1999-9999"); x["detail"] != nil || len(x["findings"].([]any)) != 0 {
		t.Error(x)
	}

	load("Two", 20000, maxBatch)
	if e := c.expect(400, "GET", "/api/findings/keys", ""); !strings.Contains(said(e["error"]), "2,000") && !strings.Contains(said(e["error"]), "2000") {
		t.Error(said(e["error"]))
	}
	n, stamps := 0, map[any]bool{}
	for page := 1; page <= 2; page++ {
		x := get(fmt.Sprint("findings/export?page=", page))
		if x["pages"] != 2.0 {
			t.Fatal(x["pages"])
		}
		stamps[x["stamp"]] = true
		n += len(x["rows"].([]any))
	}
	if n != 2110 || len(stamps) != 1 {
		t.Error("export", n, len(stamps))
	}
	// Saving something unrelated does not spoil an export that is under way; a decision does.
	c.expect(200, "POST", "/api/settings", `{"idle":60}`)
	if !stamps[get("findings/export")["stamp"]] {
		t.Error("the stamp changed with a setting")
	}
	c.expect(200, "POST", "/api/decisions/batch", `{"action":"decide","state":"not_applicable","reason":"x","date":"2026-01-01","expires":"","selected":[{"cve":"CVE-2026-20000","component":"h1","view":""}]}`)
	if stamps[get("findings/export?decided=1")["stamp"]] {
		t.Error("the stamp did not notice a decision")
	}

	for _, bad := range []string{"vulnerability", "vulnerability?cve=x", "vulnerability?cve=CVE-2026-1%27--", "vulnerability?cve=%3Cscript%3E", "findings?t=" + strings.Repeat("a", 401),
		"findings?p=1&p=2", "findings?%zz", "findings?" + strings.Repeat("k", 21) + "=1"} {
		c.expect(400, "GET", "/api/"+bad, "")
	}
	for _, odd := range []string{"page=-1", "page=x", "page=99999999999999999999", "t=%00", "t=%25", "o=__proto__", "p=0", "t=%27%3B+DROP+TABLE+decision%3B--"} {
		get("findings?" + odd)
	}
}

// What the page asks on its own does not keep the session alive.
func TestOwnRefreshIsNotActivity(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	start := time.Now()
	at := func(d time.Duration) {
		c.s.access.mu.Lock()
		c.s.access.now = func() time.Time { return start.Add(d) }
		c.s.access.mu.Unlock()
	}
	at(90 * time.Minute)
	c.expect(200, "GET", "/api/refresh/findings", "")
	c.expect(200, "GET", "/api/refresh/host?host=x", "")
	at(125 * time.Minute)
	c.expect(401, "GET", "/api/findings", "")
}

// Measured, not demanded: go test -run XXX -bench Large ./internal/web
func BenchmarkLarge(b *testing.B) {
	hs := invented(466_000)
	b.Run("picture", func(b *testing.B) {
		for b.Loop() {
			newPicture(hs)
		}
	})
	p := newPicture(hs)
	var lock sync.Mutex
	for _, q := range []string{"p=3", "o=cve", "o=product&d=1", "decided=1&o=epss"} {
		v, _ := url.ParseQuery(q)
		b.Run(q, func(b *testing.B) {
			for b.Loop() {
				p.last.chosen = nil
				_, _ = p.filter(b.Context(), nil, v, &lock)
			}
		})
	}
}
