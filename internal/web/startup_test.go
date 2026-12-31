package web

import (
	"errors"
	"testing"
	"time"
)

func TestStartup(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	// The program of the tests is not installed: nothing can be promised about tomorrow.
	if x := c.settings()["startup"]; x != nil {
		t.Fatal(x)
	}
	c.expect(400, "POST", "/api/settings/startup", `{"on":true}`)
	on, failure := false, error(nil)
	c.s.startup = startup{func() bool { return true }, func() bool { return on }, func(x bool) error {
		if failure == nil {
			on = x
		}
		return failure
	}}
	for _, bad := range []string{`{}`, `{"on":null}`, `{"on":"yes"}`, `{"on":1}`, `[]`, `x`} {
		c.expect(400, "POST", "/api/settings/startup", bad)
	}
	actions := func() int { return len(c.expect(200, "GET", "/api/state", "")["log"].([]any)) }
	before := actions()
	c.expect(200, "POST", "/api/settings/startup", `{"on":true}`)
	c.expect(200, "POST", "/api/settings/startup", `{"on":true}`)
	if !on || c.settings()["startup"] != true || actions() != before+1 {
		t.Error(on, c.settings()["startup"], actions()-before)
	}
	failure = errors.New("no")
	if n, _, _ := c.ask("POST", "/api/settings/startup", `{"on":false}`); n < 400 || !on || actions() != before+1 {
		t.Error("a failure was recorded as a change", n, on)
	}
}

func TestQuit(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	c.expect(400, "POST", "/api/quit", `{}`) // nobody said how
	closed := make(chan struct{})
	c.s.OnQuit(func() { close(closed) })
	c.expect(200, "POST", "/api/quit", `{}`)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Error("it did not close")
	}
}
