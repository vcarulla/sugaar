package web

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/vcarulla/sugaar/internal/dates"
	"github.com/vcarulla/sugaar/internal/model"
)

var inSixMonths = dates.Plus(model.Today(), 0, 6, 0)

func TestDatesEnteredByAPerson(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	today := model.Today()
	en := func(a, m, d int) string { return dates.Plus(today, a, m, d) }
	n := 0
	decide := func(code int, cve, state, date, expires string) {
		t.Helper()
		n++
		body := `"state":"` + state + `","reason":"m","date":"` + date + `","expires":"` + expires + `"`
		c.expect(code, "POST", "/api/decisions", fmt.Sprintf(`{"row":{"cve":"%s","component":"h%d",%s,"view":""}}`, cve, n, body))
		c.expect(code, "POST", "/api/decisions/batch", fmt.Sprintf(`{"action":"decide",%s,"selected":[{"cve":"%s","component":"batch%d","view":""}]}`, body, cve, n))
	}
	const cve = "CVE-2020-0001"
	for _, x := range []struct {
		code                 int
		state, date, expires string
	}{
		{200, "mitigated", today, en(0, 0, 1)}, {200, "mitigated", today, en(1, 0, 0)}, {200, "not_applicable", today, ""}, {200, "not_applicable", today, en(5, 0, 0)}, {200, "accepted", en(-1, 0, 0), en(0, 1, 0)},
		{400, "mitigated", today, ""}, {400, "mitigated", today, today}, {400, "mitigated", today, en(0, 0, -1)}, {400, "mitigated", today, en(1, 0, 1)}, {400, "accepted", today, "9999-12-31"}, {400, "not_applicable", today, en(5, 0, 1)},
		{400, "mitigated", en(0, 0, 1), en(0, 1, 0)}, {400, "mitigated", en(-10, 0, -1), en(0, 1, 0)}, {400, "mitigated", "2018-12-31", en(0, 1, 0)},
		{400, "mitigated", "2027-02-29", en(0, 1, 0)}, {400, "mitigated", today, "2027-02-30"}, {400, "mitigated", "0000-00-00", en(0, 1, 0)}, {400, "mitigated", "-1", en(0, 1, 0)},
		{400, "mitigated", today, "31/12/2027"}, {400, "mitigated", "", en(0, 1, 0)},
	} {
		decide(x.code, cve, x.state, x.date, x.expires)
	}
	decide(400, "not-a-cve", "mitigated", today, en(0, 1, 0))

	seen := func(code int, date string) {
		t.Helper()
		n++
		c.expect(code, "POST", "/api/inventory", fmt.Sprintf(`{"row":{"product":"unlisted:Program","version":"1","component":"v%d","environment":"","exposure":"internal","seen":"%s","note":"","origin":""}}`, n, date))
		text := fmt.Sprintf("product,version,host,seen\nProgram,2,csv%d,%s\n", n, date)
		rows, err := model.ReadImport(text, nil)
		if err != nil || len(rows) != 1 || !rows[0].Error.Empty() != (code == 400) {
			t.Error("when checking the file", date, rows, err)
		}
		b, _ := json.Marshal(map[string]string{"text": text})
		c.expect(code, "POST", "/api/import", string(b))
	}
	for f, code := range map[string]int{today: 200, en(-10, 0, 0): 200, en(0, 0, 1): 400, en(-10, 0, -1): 400, "2026-02-30": 400, "yesterday": 400, "1e3": 400} {
		seen(code, f)
	}
}

// What was entered before these rules can still be edited without touching the date.
func TestOldDates(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	if _, err := c.s.b.ExecContext(t.Context(), "INSERT INTO decision(cve, component, state, reason, date, expires, view) VALUES('CVE-2020-0001','h1','mitigated','m','2005-01-01','2099-01-01','')"); err != nil {
		t.Fatal(err)
	}
	d := c.expect(200, "GET", "/api/state", "")["decisions"].([]any)[0].(map[string]any)
	original, _ := json.Marshal(d)
	d["reason"] = "other"
	row, _ := json.Marshal(d)
	c.expect(200, "POST", "/api/decisions", `{"original":`+string(original)+`,"row":`+string(row)+`}`)
	second := strings.Replace(string(row), "2099-01-01", "2098-01-01", 1)
	c.expect(400, "POST", "/api/decisions", `{"original":`+string(row)+`,"row":`+second+`}`)
}

func TestNumbersEnteredByAPerson(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	for _, p := range []string{"-1", "0", "80", "1023", "65536", "99999999999999999999", "8788.5", "1e99", `"8788"`, "null", "NaN", "3i", "0x22"} {
		c.expect(400, "POST", "/api/agents/invite", `{"host":"h","address":"10.0.0.1","environment":"","port":`+p+`}`)
	}
	for _, x := range []string{`{"id":-1}`, `{"id":0}`, `{"id":1.5}`, `{"id":99999999999999999999}`, `{"id":"1"}`} {
		c.expect(400, "POST", "/api/sources/custom/remove", x)
	}
	for _, p := range []int{-1, 65536, 1 << 40} {
		if _, err := New(t.Context(), c.s.b, p); err == nil || !strings.Contains(err.Error(), "does not exist") {
			t.Error(p, err)
		}
	}
}

func TestExportLog(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	export := func(code int, from, until string) map[string]any {
		t.Helper()
		return c.expect(code, "POST", "/api/log/export", `{"from":"`+from+`","until":"`+until+`"}`)
	}
	execute := func(q string, xs ...any) {
		t.Helper()
		if _, err := c.s.b.ExecContext(t.Context(), q, xs...); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 400 { // more than the 300 the page shows
		execute("INSERT INTO log(time, user, action, detail) VALUES(?,?,?,?)", fmt.Sprintf("2026-%02d-10T23:59:59-03:00", 1+i%12), "ana", "x", fmt.Sprint(i))
	}
	all := export(200, "", "")
	if n := len(all["rows"].([]any)); n < 400 || all["missing"].(float64) != 0 {
		t.Fatal(n, all["missing"])
	}
	january := export(200, "2026-01-10", "2026-01-10")
	if n := len(january["rows"].([]any)); n != 34 || january["missing"].(float64) != 0 { // filtering does not mean missing
		t.Fatal(n, january["missing"])
	}
	e := c.expect(200, "GET", "/api/state", "")
	if a := e["log"].([]any)[0].(map[string]any); said(a["action"]) != "log: exported" || !strings.Contains(said(a["detail"]), "from 2026-01-10") {
		t.Error(a)
	}
	execute("DELETE FROM log WHERE detail='200'")
	if x := export(200, "", ""); x["missing"].(float64) != 1 {
		t.Error("the deleted row goes unnoticed", x["missing"])
	}
	execute("DELETE FROM log WHERE id=1 OR id=(SELECT max(id) FROM log)")
	if x := export(200, "", ""); x["missing"].(float64) != 3 {
		t.Error("the first and last go unnoticed", x["missing"])
	}
	for _, x := range [][2]string{{"2026-02-01", "2026-01-01"}, {"2026-02-30", ""}, {"", "x"}, {dates.Plus(model.Today(), 0, 0, 1), ""}, {"1990-01-01", "1990-01-02"}} {
		export(400, x[0], x[1])
	}
}
