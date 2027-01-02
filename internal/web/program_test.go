package web

import (
	"context"
	"errors"
	"testing"

	"github.com/vcarulla/sugaar/internal/feeds"
)

func TestUpdateProgram(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	const update, restart = "/api/program/update", "/api/program/restart"
	c.s.Program("0.1.3", "")
	if err := c.s.saveReleases(t.Context(), []feeds.Release{{Version: "0.2.0"}, {Version: "0.1.2"}}); err != nil {
		t.Fatal(err)
	}
	ask := func() string { // what the page sees once the work is done
		t.Helper()
		c.s.wg.Wait()
		return c.expect(200, "GET", "/api/state", "")["program"].(map[string]any)["stage"].(string)
	}
	c.expect(400, "POST", update, `{"version":"0.2.0"}`) // built from the source

	restarted, closed, installed := 0, 0, ""
	c.s.SelfUpdate(func() error { restarted++; return nil })
	c.s.OnQuit(func() { closed++ })
	var broken error
	c.s.upgrade.get = func(_ context.Context, version, _ string) ([]byte, error) { return []byte("file " + version), broken }
	c.s.upgrade.install = func(_ context.Context, version string, file []byte) error {
		installed = version + ": " + string(file)
		return nil
	}
	for _, bad := range []string{`{}`, `{"version":"0.1.2"}`, `{"version":"0.3.0"}`, `{"version":"../x"}`} {
		c.expect(400, "POST", update, bad)
	}
	c.expect(400, "POST", restart, `{}`)
	if x := ask(); x != "" || installed != "" {
		t.Fatal(x, installed)
	}

	broken = errors.New("no connection")
	c.expect(200, "POST", update, `{"version":"0.2.0"}`)
	if x := ask(); x != updateFailed || installed != "" {
		t.Fatal(x, installed)
	}
	c.expect(400, "POST", restart, `{}`)

	broken = nil
	c.expect(200, "POST", update, `{"version":"0.2.0"}`)
	if x := ask(); x != updateReady || installed != "0.2.0: file 0.2.0" {
		t.Fatal(x, installed)
	}
	installed = ""
	c.expect(200, "POST", update, `{"version":"0.2.0"}`)
	if ask(); installed != "" {
		t.Error("it was installed twice")
	}
	c.expect(200, "POST", restart, `{}`)
	if restarted != 1 || closed != 1 {
		t.Error(restarted, closed)
	}
}

// It cannot be closed if the new one did not start.
func TestRestartThatFails(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	c.s.SelfUpdate(func() error { return errors.New("no") })
	c.s.OnQuit(func() { t.Error("it was closed") })
	c.s.upgrade.stage = updateReady
	c.expect(500, "POST", "/api/program/restart", `{}`)
}
