package web

import (
	"fmt"
	"strings"
	"testing"

	"github.com/vcarulla/sugaar/internal/channel"
)

func TestSuspicions(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	odd := func(wanted ...string) []any {
		t.Helper()
		xs := c.expect(200, "GET", "/api/state", "")["suspicions"].([]any)
		var has []string
		for _, x := range xs {
			has = append(has, x.(map[string]any)["kind"].(string))
		}
		if len(has) != len(wanted) {
			t.Fatal(has, "instead of", wanted)
		}
		for _, q := range wanted {
			if !strings.Contains(strings.Join(has, " "), q) {
				t.Fatal(has, "instead of", wanted)
			}
		}
		return xs
	}
	review := func(code int, x any, times int) {
		t.Helper()
		c.expect(code, "POST", "/api/suspicions/review", fmt.Sprintf(`{"id":%v,"times":%d}`, x.(map[string]any)["id"], times))
	}
	sql := func(q string) {
		t.Helper()
		if _, err := c.s.b.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}

	a := c.host("h1")
	a.join()
	i := example()
	for n := range 60 {
		i.Place.Packages[fmt.Sprintf("p%d", n)] = "2.0-1"
	}
	a.expect(204, channel.ReportPath, i)
	i.Place.Packages["p0"] = "2.0-2" // updating is normal
	delete(i.Place.Packages, "p1")
	a.expect(204, channel.ReportPath, i)
	odd()

	i.Place.Packages["p0"] = "1.9-1"
	a.expect(204, channel.ReportPath, i)
	x := odd("downgraded")[0]
	if d := said(x.(map[string]any)["detail"]); d != "p0 from 2.0-2 to 1.9-1" {
		t.Error(d)
	}
	a.expect(204, channel.ReportPath, i) // the same again is not news
	review(409, x, 5)
	review(200, x, 1)
	odd()

	for n := range 30 {
		delete(i.Place.Packages, fmt.Sprintf("p%d", n+2))
	}
	a.expect(204, channel.ReportPath, i)
	review(200, odd("missing")[0], 1)

	sql("UPDATE agent SET addresses='10.0.0.9'")
	a.expect(204, channel.ReportPath, i)
	a.expect(204, channel.ReportPath, i)
	review(200, odd("address")[0], 1)
	sql("UPDATE agent SET addresses='127.0.0.1 10.0.0.9'") // back to a known one
	a.expect(204, channel.ReportPath, i)
	odd()

	// Another one takes its place with a new code: the real one is locked out, and it shows.
	b := c.host("h1")
	b.join()
	a.expect(403, channel.ReportPath, i)
	odd() // it just changed: it may be a report already on its way
	sql("UPDATE old_fingerprint SET until=1")
	a.expect(403, channel.ReportPath, i)
	a.expect(403, channel.RenewPath, map[string]string{"next": strings.Repeat("a", 64)})
	if v := odd("identity")[0].(map[string]any)["times"]; v != 2.0 {
		t.Error(v)
	}
	c.host("h9").expect(403, channel.ReportPath, i) // a stranger raises no warnings
	odd("identity")
	c.expect(200, "POST", "/api/agents/remove", `{"host":"h1"}`)
	odd()
}

func TestSuspectCopiedIdentity(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	a := joinReal(t, c.code("h1"))
	a.reports(true)
	copied := a.read()
	a.makeOld()
	a.reports(true)
	a.reports(true)
	if _, err := c.s.b.ExecContext(t.Context(), "UPDATE old_fingerprint SET until=1"); err != nil {
		t.Fatal(err)
	}
	a.reports(true)
	if n := len(c.expect(200, "GET", "/api/state", "")["suspicions"].([]any)); n != 0 {
		t.Fatal("it warned for no reason")
	}
	a.put(copied)
	a.reports(false)
	if n := len(c.expect(200, "GET", "/api/state", "")["suspicions"].([]any)); n != 1 {
		t.Fatal("it did not warn")
	}
}
