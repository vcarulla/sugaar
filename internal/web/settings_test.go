package web

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vcarulla/sugaar/internal/channel"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/report"
	"github.com/vcarulla/sugaar/internal/schedule"
)

func (c *client) settings() map[string]any {
	c.t.Helper()
	return c.expect(200, "GET", "/api/state", "")["settings"].(map[string]any)
}

func TestSettingsValidation(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	if s := c.settings(); s["updates"].(map[string]any)["mode"] != "auto" || s["idle"] != 120.0 || s["expiry"] != 6.0 || len(s["environments"].([]any)) != 6 {
		t.Fatal(s)
	}
	if u := c.settings()["updates"].(map[string]any); u["week"] == nil || u["times"] == nil {
		t.Fatal("the page expects lists", u)
	}
	before := len(c.expect(200, "GET", "/api/state", "")["log"].([]any))
	for _, bad := range []string{
		`{"updates":{"mode":"x"}}`, `{"updates":{"mode":"hours","every":0}}`, `{"updates":{"mode":"hours","every":25}}`, `{"updates":{"mode":"hours","every":1.5}}`, `{"updates":{"mode":"hours","every":"6"}}`,
		`{"updates":{"mode":"hours","every":99999999999999999999}}`, `{"updates":{"mode":"week","week":[],"times":["10:00"]}}`, `{"updates":{"mode":"week","week":[7],"times":["10:00"]}}`,
		`{"updates":{"mode":"week","week":[1],"times":[]}}`, `{"updates":{"mode":"days","every":1,"times":["25:00"]}}`, `{"updates":{"mode":"days","every":1,"times":["10:00:00"]}}`,
		`{"updates":{"mode":"days","every":1,"times":["10:00'; DROP TABLE setting;--"]}}`, `{"updates":{"mode":"days","every":-3,"times":["10:00"]}}`, `{"review":{"mode":"days","every":31,"times":["10:00"]}}`,
		`{"updates":{"mode":"hours","every":1}}`, `{"idle":0}`, `{"idle":-15}`, `{"idle":16}`, `{"idle":100000}`, `{"expiry":0}`, `{"expiry":13}`, `{"expiry":"6"}`,
		// Half valid: nothing is saved.
		`{"idle":15,"expiry":7}`,
	} {
		c.expect(400, "POST", "/api/settings", bad)
	}
	for _, bad := range []string{`{}`, `{"summary":7,"findings":50,"tables":100,"period":"90","theme":"dark","picture":true}`, `{"summary":-1,"findings":50,"tables":100,"period":"90","theme":"dark","picture":true}`, `{"summary":10,"findings":1e9,"tables":100,"period":"90","theme":"dark","picture":true}`,
		`{"summary":10,"findings":50,"tables":100,"period":"<b>","theme":"dark","picture":true}`, `{"summary":10,"findings":50,"tables":100,"period":"","theme":"dark","picture":true}`,
		// Appearance: only the three themes, and yes or no for the picture.
		`{"summary":10,"findings":50,"tables":100,"period":"90"}`, `{"summary":10,"findings":50,"tables":100,"period":"90","theme":"Dark","picture":true}`,
		`{"summary":10,"findings":50,"tables":100,"period":"90","theme":"dark\"><script>","picture":true}`, `{"summary":10,"findings":50,"tables":100,"period":"90","theme":"dark","picture":"https://a.test/x.png"}`} {
		c.expect(400, "POST", "/api/settings/view", bad)
	}
	c.expect(200, "POST", "/api/settings", `{}`)
	e := c.expect(200, "POST", "/api/settings", `{"idle":120}`)
	if s := e["settings"].(map[string]any); s["idle"] != 120.0 || len(e["log"].([]any)) != before {
		t.Error("something changed", s, e["log"])
	}

	e = c.expect(200, "POST", "/api/settings", `{"updates":{"mode":"week","week":[4,1],"times":["18:00","10:00"]},"expiry":3}`)
	a := e["log"].([]any)[0].(map[string]any)
	if d := said(a["detail"]); d != "public lists: Monday, Thursday at 10:00, 18:00; decisions expire after 3 months" {
		t.Error(d)
	}
	s := e["settings"].(map[string]any)
	next, err := time.Parse(time.RFC3339, s["next_update"].(string))
	if err != nil || !next.After(time.Now()) || !slices.Contains([]time.Weekday{1, 4}, next.Weekday()) || s["idle"] != 120.0 {
		t.Error(next, err, s)
	}
	// Choosing the same again neither logs nor restarts the count of days.
	since := s["updates"].(map[string]any)["since"]
	e = c.expect(200, "POST", "/api/settings", `{"updates":{"mode":"week","week":[1,4],"times":["10:00","18:00"]}}`)
	if e["settings"].(map[string]any)["updates"].(map[string]any)["since"] != since || len(e["log"].([]any)) != before+1 {
		t.Error("the same schedule counted as a change")
	}
}

func TestIdleTime(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	after := func(d time.Duration) {
		c.s.access.mu.Lock()
		c.s.access.now = func() time.Time { return time.Now().Add(d) }
		c.s.access.mu.Unlock()
	}
	c.expect(200, "POST", "/api/settings", `{"idle":15}`)
	after(14 * time.Minute)
	c.expect(200, "GET", "/api/state", "")
	after(30 * time.Minute)
	c.expect(401, "GET", "/api/state", "")
}

func TestViewIsPerPerson(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	if _, err := c.s.b.ExecContext(t.Context(), "INSERT INTO user(name, password, created) SELECT 'eva', password, created FROM user"); err != nil {
		t.Fatal(err)
	}
	x := other(t, c.s)
	x.token = x.expect(200, "POST", "/api/login", `{"user":"eva","password":"`+testPassword+`"}`)["token"].(string)
	x.expect(200, "POST", "/api/settings/view", `{"summary":5,"findings":0,"tables":25,"period":"all","theme":"dark","picture":true}`)
	a, b := c.expect(200, "GET", "/api/state", "")["view"].(map[string]any), x.expect(200, "GET", "/api/state", "")["view"].(map[string]any)
	if a["summary"] != 10.0 || b["summary"] != 5.0 || b["findings"] != 0.0 || b["period"] != "all" ||
		a["theme"] != "auto" || a["picture"] != true || b["theme"] != "dark" {
		t.Error(a, b)
	}
}

func TestEnvironments(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	do := func(code int, body string) map[string]any {
		t.Helper()
		return c.expect(code, "POST", "/api/settings/environments", body)
	}
	names := func() string {
		b, _ := json.Marshal(c.settings()["environments"])
		return string(b)
	}
	h := c.host("h1")
	h.join()
	h.expect(204, channel.ReportPath, example())
	c.expect(200, "POST", "/api/card", `{"host":"h1","importance":"high","environment":"Production"}`)
	c.expect(200, "POST", "/api/inventory", `{"row":{"product":"nginx","version":"1.0","component":"h2","environment":"Branch","exposure":"internal","seen":"2026-01-01","note":"","origin":""}}`)

	for _, bad := range []string{`{}`, `{"action":"x"}`, `{"action":"add","name":""}`, `{"action":"add","name":"  \u200b "}`, `{"action":"add","name":"pRoDuction"}`, `{"action":"add","name":"` + strings.Repeat("a", 61) + `"}`,
		`{"action":"rename","name":"Home","to":"office"}`, `{"action":"rename","name":"Home","to":"branch"}`, `{"action":"rename","name":"Home","to":""}`,
		`{"action":"remove","name":"Production"}`, `{"action":"remove","name":"Production","replace":true,"to":"Production"}`, `{"action":"remove","name":"Production","replace":true,"to":"Unknown"}`} {
		do(400, bad)
	}
	do(409, `{"action":"rename","name":"None","to":"x"}`)
	do(409, `{"action":"remove","name":"None"}`)
	do(409, `{"action":"order","order":["Home"]}`)
	if names() != `["Home","Office","Production","Staging","Test","Development"]` {
		t.Fatal(names())
	}
	do(200, `{"action":"add","name":" North <b>1</b> "}`)
	do(200, `{"action":"rename","name":"Production","to":"production 1"}`)
	do(200, `{"action":"remove","name":"Test"}`)
	do(200, `{"action":"order","order":["production 1","Home","Office","Staging","Development","North <b>1</b>"]}`)
	if names() != `["production 1","Home","Office","Staging","Development","North \u003cb\u003e1\u003c/b\u003e"]` {
		t.Fatal(names())
	}
	d, err := model.Read(t.Context(), c.s.b)
	if err != nil || d.Cards["h1"].Environment != "production 1" {
		t.Fatal(d.Cards, err)
	}
	// One typed by hand is not in the list, but it can be replaced.
	if u := c.settings()["used"].(map[string]any)["Branch"].(map[string]any); u["products"] != 1.0 {
		t.Error(u)
	}
	do(200, `{"action":"remove","name":"Branch","replace":true,"to":"Office"}`)
	do(200, `{"action":"remove","name":"production 1","replace":true,"to":""}`)
	if u := c.settings()["used"].(map[string]any); len(u) != 1 || u["Office"] == nil {
		t.Error(u)
	}
	for i := len(c.settings()["environments"].([]any)); i < maxEnvironments; i++ {
		do(200, fmt.Sprintf(`{"action":"add","name":"e%d"}`, i))
	}
	do(400, `{"action":"add","name":"one more"}`)
}

// What each choice does, without waiting for the clock.
func TestTurns(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	ctx := t.Context()
	reads := 0
	read := mac()
	c.s.reader = func(a context.Context, b string) (*report.Report, error) { reads++; return read(a, b) }
	c.s.manual = true // no real downloads when it reports
	c.expect(200, "POST", "/api/local/save", `{"host":"my mac","skip":[]}`)
	c.s.manual = false
	reads = 0
	c.expect(200, "POST", "/api/settings", `{"updates":{"mode":"manual"},"review":{"mode":"manual"}}`)
	now, tt := time.Now(), &turns{}
	for i := range 50 {
		c.s.turn(ctx, tt, now.Add(time.Duration(i)*time.Hour))
	}
	if reads != 0 || c.s.readTask().Active || !tt.update.IsZero() || c.s.automatic(ctx) {
		t.Fatal("by hand only, and it did something on its own", reads)
	}
	c.expect(200, "POST", "/api/settings", `{"review":{"mode":"hours","every":3}}`)
	c.s.turn(ctx, tt, now)
	if reads != 0 {
		t.Fatal("too early")
	}
	c.s.turn(ctx, tt, now.Add(3*time.Hour+time.Minute))
	if reads != 1 {
		t.Fatal(reads)
	}
	c.s.turn(ctx, tt, now.Add(3*time.Hour+2*time.Minute)) // the test clock did not move: not again until a while later
	if reads != 1 {
		t.Fatal(reads)
	}
	// Automatic: when it opens, even if it was checked a moment ago, and then every six hours.
	c.expect(200, "POST", "/api/settings", `{"review":{"mode":"auto"}}`)
	reads, tt = 0, &turns{}
	for i := range 20 {
		c.s.turn(ctx, tt, now.Add(time.Duration(i)*time.Minute))
	}
	if reads != 1 {
		t.Fatal(reads)
	}
}

func TestAgain(t *testing.T) {
	now := time.Date(2026, 5, 4, 10, 0, 0, 0, time.Local)
	s := schedule.S{Mode: schedule.Days, Every: 1, Times: []string{"10:00"}, Since: now.AddDate(0, 0, -5)}
	for _, x := range []struct {
		s     schedule.S
		since time.Duration
		want  bool
	}{{s, 4 * time.Minute, true}, {s, 0, false}, {s, 15 * time.Minute, true}, {schedule.S{Mode: schedule.Auto}, 4 * time.Minute, false}} {
		if again(x.s, now.Add(-x.since), now) != x.want {
			t.Error(x)
		}
	}
}

func TestRetries(t *testing.T) {
	c := startTest(t)
	last := func() time.Time { x, _ := lastUpdate(t.Context(), c.s.b); return x }
	began, wrong := time.Now(), []msg.M{msg.Text("x")}
	for range 20 {
		c.s.updated(began, wrong, true)
	}
	if !last().IsZero() {
		t.Fatal("without a connection there was no attempt")
	}
	for range maxTries - 1 {
		c.s.updated(began, wrong, false)
	}
	if !last().IsZero() {
		t.Fatal("it gave up too early")
	}
	c.s.updated(began, wrong, false)
	if last().IsZero() {
		t.Fatal("it never gives up")
	}
	s := schedule.S{Mode: schedule.Hours, Every: 1}
	if s.Due(last(), time.Now()) {
		t.Fatal("due again")
	}
}
