package web

import (
	"strings"
	"testing"
	"time"

	"github.com/vcarulla/sugaar/internal/channel"
)

func TestMarkChangesWithHosts(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	e := c.host("h1")
	previous := ""
	change := func(what string) {
		t.Helper()
		m := c.expect(200, "GET", "/api/task", "")["mark"].(string)
		if m == previous {
			t.Error("it does not notice:", what)
		}
		if x := c.expect(200, "GET", "/api/refresh", "")["mark"]; x != m {
			t.Errorf("%s: %v instead of %s", what, x, m)
		}
		previous = m
	}
	change("code")
	if _, err := c.s.b.ExecContext(t.Context(), "UPDATE invitation SET expires=1"); err != nil {
		t.Fatal(err)
	}
	change("expired")
	e.expect(403, channel.JoinPath, map[string]string{"token": e.c.Token})
	c.host("h2") // creating another does not hide the expired one
	if n := len(c.expect(200, "GET", "/api/state", "")["agents"].(map[string]any)["invitations"].([]any)); n != 2 {
		t.Error(n)
	}
	e = c.host("h1")
	change("another code")
	e.join()
	change("connected")
	e.expect(204, channel.ReportPath, example())
	change("reported")
}

func TestRenewCode(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	e := c.host("h1")
	_, port, _ := strings.Cut(e.c.Addresses[0], ":")
	body := func(host, port string) string {
		return `{"host":"` + host + `","address":"127.0.0.1","port":` + port + `}`
	}
	waiting := func() int {
		return len(c.expect(200, "GET", "/api/state", "")["agents"].(map[string]any)["invitations"].([]any))
	}
	// It replaces the one waiting, also when it has already expired.
	if _, err := c.s.b.ExecContext(t.Context(), "UPDATE invitation SET expires=1"); err != nil {
		t.Fatal(err)
	}
	d := c.expect(200, "POST", "/api/agents/invite/renew", body("h1", port))
	if d["seconds"] != 600.0 || waiting() != 1 {
		t.Fatal(d["seconds"], waiting())
	}
	e.expect(403, channel.JoinPath, map[string]string{"token": e.c.Token}) // the previous one
	code, err := channel.ReadCode(d["code"].(string))
	if err != nil {
		t.Fatal(err)
	}
	// It invents nothing: neither for another host, nor on another port.
	c.expect(400, "POST", "/api/agents/invite/renew", body("h2", port))
	c.expect(400, "POST", "/api/agents/invite/renew", body("h1", "9001"))
	e.c = code
	e.join()
	c.expect(400, "POST", "/api/agents/invite/renew", body("h1", port)) // it connected just before
	if waiting() != 0 {
		t.Fatal("a loose code was left")
	}
	// The page renewing on its own does not keep the session open.
	before := c.lastUse()
	time.Sleep(20 * time.Millisecond) // the clock of Windows moves in steps
	c.host("h3")
	if !c.lastUse().After(before) {
		t.Fatal("creating one is activity")
	}
	before = c.lastUse()
	time.Sleep(20 * time.Millisecond)
	c.expect(200, "POST", "/api/agents/invite/renew", body("h3", port))
	if !c.lastUse().Equal(before) {
		t.Fatal("renewing counted as activity")
	}
}

// lastUse is the last activity of the only open session.
func (c *client) lastUse() (last time.Time) {
	c.s.access.mu.Lock()
	defer c.s.access.mu.Unlock()
	for _, x := range c.s.access.sessions {
		last = x.lastUsed
	}
	return last
}
