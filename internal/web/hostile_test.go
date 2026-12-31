package web

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// A lying custom source can raise alarms but hide nothing, and once removed everything goes back to how it was.
func TestLyingSource(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	raise := func(name, text string) map[string]any {
		b, _ := json.Marshal(map[string]string{"name": name, "format": "csv", "text": text})
		return c.expect(200, "POST", "/api/sources/custom", string(b))
	}
	one := func(map[string]any) map[string]any {
		t.Helper()
		hs := c.findings()
		if len(hs) != 1 {
			t.Fatal("findings", len(hs))
		}
		return hs[0].(map[string]any)
	}
	c.expect(200, "POST", "/api/inventory", `{"row":{"product":"unlisted:My Program","version":"1","component":"h1","environment":"HOME","exposure":"internal","seen":"2026-01-01","note":"","origin":""}}`)
	before := one(raise("Supplier", "cve,product,versions,cvss\nCVE-2026-9999,My Program,< 2,7.5\n"))

	// It tries to lower it: another affected version, zero CVSS, "not exploited".
	low := one(raise("Lower", "cve,product,versions,exploited,cvss\nCVE-2026-9999,My Program,< 0.1,no,0\nCVE-2026-9999,My Program,*,no,0.1\n"))
	if low["priority"] != before["priority"] || low["cvss"] != before["cvss"] {
		t.Error("a source lowered what another one says", before, low)
	}
	c.expect(200, "POST", "/api/decisions/batch", `{"action":"decide","state":"mitigated","reason":"filtered","date":"2026-01-01","expires":"`+inSixMonths+`","selected":[{"cve":"CVE-2026-9999","component":"h1"}]}`)
	decided := one(c.expect(200, "GET", "/api/state", ""))
	if decided["decision"] != "mitigated: filtered" {
		t.Fatal(decided)
	}
	// It tries to raise an alarm: it shows who says so.
	rises := one(raise("Alarm", "cve,exploited,cvss,note\nCVE-2026-9999,yes,10,<img src=x onerror=alert(1)>'; DROP TABLE decision;--\n"))
	if rises["priority"].(float64) >= before["priority"].(float64) || rises["exploited_per"] != "Alarm" {
		t.Error(rises)
	}
	// Many notes from one source do not take room from another's.
	many := "cve,cvss,note\n"
	for i := range 50 {
		many += fmt.Sprintf("CVE-2026-9999,1,filler %d\n", i)
	}
	raise("AAA", many)
	raise("Zeta", "cve,cvss,note\nCVE-2026-9999,1,the one that matters\n")
	madeBy := map[string]int{}
	for _, n := range c.expect(200, "GET", "/api/vulnerability?cve=CVE-2026-9999", "")["detail"].(map[string]any)["custom"].([]any) {
		madeBy[n.(map[string]any)["source"].(string)]++
	}
	if madeBy["AAA"] != maxNotes+1 || madeBy["Zeta"] != 1 {
		t.Error(madeBy)
	}
	c.expect(200, "POST", "/api/sources/custom/remove", `{"id":4}`)
	c.expect(200, "POST", "/api/sources/custom/remove", `{"id":5}`)
	if rises["reopened"] == nil {
		t.Error("it did not reopen it")
	}
	if h := one(c.expect(200, "POST", "/api/sources/custom/remove", `{"id":3}`)); h["decision"] != decided["decision"] || h["reopened"] != nil {
		t.Error("the decision did not apply again", h)
	}
	after := one(c.expect(200, "POST", "/api/sources/custom/remove", `{"id":2}`))
	before["decision"] = decided["decision"]
	a, _ := json.Marshal(before)
	d, _ := json.Marshal(after)
	if string(a) != string(d) {
		t.Errorf("it did not go back to how it was:\n%s\n%s", a, d)
	}
}

// A source that changes a lot can be used, but it asks first.
func TestSourceNeedingConfirmation(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	c.expect(200, "POST", "/api/inventory", `{"row":{"product":"unlisted:My Program","version":"1","component":"h1","environment":"HOME","exposure":"internal","seen":"2026-01-01","note":"","origin":""}}`)
	build := func(n, from int) string {
		x := "cve,product,exploited\n"
		for i := range n {
			x += fmt.Sprintf("CVE-2026-%d,My Program,yes\n", from+i)
		}
		return x
	}
	ask := func(code, id int, text, accept string) map[string]any {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"id": id, "name": fmt.Sprint("Large ", len(text)), "format": "csv", "text": text, "accept": accept})
		return c.expect(code, "POST", "/api/sources/custom", string(b))
	}
	fingerprint := func(e map[string]any, reasons int) string {
		t.Helper()
		d := e["confirm"].(map[string]any)
		if len(d["reasons"].([]any)) != reasons {
			t.Error(d["reasons"])
		}
		return d["fingerprint"].(string)
	}
	h := fingerprint(ask(409, 0, build(60, 10000), ""), 2)
	e := c.expect(200, "GET", "/api/state", "")
	if len(e["custom_sources"].([]any)) != 0 || len(c.findings()) != 0 {
		t.Fatal("it saved before being accepted")
	}
	ask(409, 0, build(61, 10000), h) // the permission only covers what was shown
	e = ask(200, 0, build(60, 10000), h)
	if len(c.findings()) != 60 {
		t.Fatal(len(c.findings()))
	}
	if d := said(e["log"].([]any)[0].(map[string]any)["detail"]); !strings.Contains(d, "Accepted these warnings") {
		t.Error(d)
	}
	ask(200, 1, build(60, 10000), "")                // the same one does not ask
	fingerprint(ask(409, 1, build(5, 10000), ""), 1) // almost all disappear
	minus := strings.ReplaceAll(strings.Replace(build(60, 10000), "exploited", "exploited,versions", 1), ",yes", ",yes,< 0.1")
	fingerprint(ask(409, 1, minus, ""), 1) // all remain, but they no longer reach any version
	ask(200, 1, build(62, 10000), "")      // nor does a small change
	ranges := func(n int) string {
		x := "cve,product,versions\n"
		for i := range n {
			x += fmt.Sprintf("CVE-2026-5555,Other,1.%d\n", i)
		}
		return x
	}
	second := ask(200, 0, ranges(100), "")["custom_sources"].([]any)
	id := 0
	for _, f := range second {
		id = max(id, int(f.(map[string]any)["id"].(float64)))
	}
	fingerprint(ask(409, id, ranges(3), ""), 1)                           // the same vulnerability, almost without versions
	fingerprint(ask(409, 0, "cve,exploited\nCVE-2099-0001,yes\n", ""), 1) // a year that has not come
}
