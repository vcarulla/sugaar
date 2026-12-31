package web

import (
	"crypto/tls"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vcarulla/sugaar/internal/agent"
	"github.com/vcarulla/sugaar/internal/channel"
)

// real is the actual agent, without reading this computer.
type real struct {
	t   *testing.T
	dir string
}

func (c *client) code(name string) string {
	c.t.Helper()
	c.s.network.mu.Lock()
	port := c.s.network.port
	c.s.network.mu.Unlock()
	if port == 0 {
		port = freePort(c.t)
	}
	return c.expect(200, "POST", "/api/agents/invite", `{"host":"`+name+`","address":"127.0.0.1","port":`+strconv.Itoa(port)+`}`)["code"].(string)
}

func joinReal(t *testing.T, code string) real {
	t.Helper()
	a := real{t, filepath.Join(t.TempDir(), "agent")}
	if err := agent.Prepare(a.dir); err != nil {
		t.Fatal(err)
	}
	if err := agent.Join(t.Context(), a.dir, code); err != nil {
		t.Fatal(err)
	}
	return a
}

func (a real) read() []byte {
	b, err := os.ReadFile(filepath.Join(a.dir, "agent.json"))
	if err != nil {
		a.t.Fatal(err)
	}
	return b
}

func (a real) put(b []byte) {
	if err := os.WriteFile(filepath.Join(a.dir, "agent.json"), b, 0o600); err != nil {
		a.t.Fatal(err)
	}
}

func (a real) field(n string) string {
	var m map[string]any
	if err := json.Unmarshal(a.read(), &m); err != nil {
		a.t.Fatal(err)
	}
	s, _ := m[n].(string)
	return s
}

func (a real) makeOld() {
	var m map[string]any
	_ = json.Unmarshal(a.read(), &m)
	m["from"] = time.Now().Add(-channel.IdentityLife - time.Hour)
	b, _ := json.Marshal(m)
	a.put(b)
}

func (a real) reports(ok bool) {
	a.t.Helper()
	notice, err := agent.Report(a.t.Context(), a.dir, example())
	if notice != nil || (err == nil) != ok {
		a.t.Fatal("notice:", notice, "error:", err)
	}
}

func TestHostRenews(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	a := joinReal(t, c.code("h1"))
	a.reports(true)
	if a.field("new") != "" {
		t.Fatal("it renewed too early")
	}
	a.makeOld()
	old, before := a.field("identity"), a.read()
	a.reports(true) // announces it
	announced := a.read()
	fresh := a.field("new")
	if fresh == "" || a.field("identity") != old {
		t.Fatal("it did not announce it")
	}

	// The announcement was lost: the server does not know it. It keeps the old one and announces again.
	if _, err := c.s.b.ExecContext(t.Context(), "UPDATE agent SET next=''"); err != nil {
		t.Fatal(err)
	}
	a.reports(true)
	if a.field("identity") != old || a.field("new") != fresh {
		t.Fatal("it lost the identity")
	}

	a.reports(true) // uses it
	if a.field("identity") != fresh || a.field("new") != "" {
		t.Fatal("it did not switch")
	}
	a.reports(true)

	// Interrupted right after the server accepted it: the host never knew.
	a.put(announced)
	a.reports(true)
	if a.field("identity") != fresh {
		t.Fatal("it did not recover")
	}
	// A copy of the old identity no longer works.
	a.put(before)
	a.reports(false)
}

func TestDoesNotAnnounceForAnother(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	a, b := c.host("h1"), c.host("h2")
	x := strings.Repeat("a", 64)
	a.expect(403, channel.RenewPath, map[string]string{"next": x}) // it has not joined yet
	a.join()
	b.join()
	a.expect(403, channel.RenewPath, map[string]string{"next": "x"})
	a.expect(204, channel.RenewPath, map[string]string{"next": x})
	a.expect(204, channel.RenewPath, map[string]string{"next": x}) // repeating is fine
	b.expect(403, channel.RenewPath, map[string]string{"next": x})
	var itsOwn string
	if err := c.s.b.QueryRowContext(t.Context(), "SELECT fingerprint FROM agent WHERE host='h1'").Scan(&itsOwn); err != nil {
		t.Fatal(err)
	}
	b.expect(403, channel.RenewPath, map[string]string{"next": itsOwn})
}

func TestServerRenews(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	a, b := joinReal(t, c.code("h1")), joinReal(t, c.code("h2"))
	a.reports(true)
	b.reports(true)
	pending := c.code("h3")
	today := time.Now()
	renew := func(days int, opened time.Duration) (current, previous string) {
		t.Helper()
		if err := c.s.renewIdentity(t.Context(), today.AddDate(0, 0, days), opened); err != nil {
			t.Fatal(err)
		}
		x := c.s.network.ids.Load()
		return x.current, x.previous
	}
	first, previous := renew(1, time.Hour)
	if previous != "" || first != a.field("server") {
		t.Fatal("it renewed too early")
	}
	// A code created before the change has to keep working.
	if _, err := c.s.b.ExecContext(t.Context(), "UPDATE invitation SET expires=expires+?", 91*24*3600); err != nil {
		t.Fatal(err)
	}
	secondOne, previous := renew(91, 0)
	if secondOne == first || previous != first {
		t.Fatal("it did not renew")
	}
	old := b.read()
	a.reports(true) // it finds out
	a.makeOld()     // and its own is due at the same time
	a.reports(true)
	a.reports(true)
	if a.field("server") != secondOne || a.field("new_server")+a.field("new") != "" {
		t.Fatal("it did not switch")
	}
	d := joinReal(t, pending)
	d.reports(true)
	d.reports(true)
	// An earlier agent, which asks for none, gets the one it knows.
	id, _ := channel.NewIdentity()
	conf, _ := channel.FromAgent(id, first)
	c.s.network.mu.Lock()
	dir := "127.0.0.1:" + strconv.Itoa(c.s.network.port)
	c.s.network.mu.Unlock()
	for _, name := range []string{"", "mi-pc.local"} {
		conf.ServerName = name
		k, err := tls.Dial("tcp", dir, conf)
		if err != nil {
			t.Fatal(name, err)
		}
		k.Close()
	}

	// h2 did not show up: it is waited for, even if another renewal is due.
	if x, p := renew(182, time.Hour); x != secondOne || p != first {
		t.Fatal("it did not wait for the straggler")
	}
	b.reports(true)
	b.reports(true)
	if x, p := renew(100, time.Hour); x != secondOne || p != "" {
		t.Fatal("it did not discard the previous one")
	}
	for _, x := range []real{a, b, d} {
		x.reports(true)
	}
	b.put(old) // whoever only knows the first one can no longer connect
	b.reports(false)

	// A straggler that does not show up in eight hours does not block it forever.
	thirdOne, _ := renew(200, 0)
	if x, p := renew(300, stragglersWait); x == thirdOne || p != thirdOne {
		t.Fatal("it got stuck")
	}
}

func TestOneReportAtATimeEvenWhenRenewing(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	a := joinReal(t, c.code("h1"))
	a.makeOld()
	a.reports(true)
	c.s.network.inProgress.Store("h1", true) // there is a report halfway with the old identity
	a.reports(false)
	c.s.network.inProgress.Delete("h1")
	a.reports(true)
}
