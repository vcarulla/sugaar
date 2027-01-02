package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vcarulla/sugaar/internal/channel"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/vault"
)

// patch puts one in the public lists, as if it had been downloaded.
func (c *client) patch(system, source, cve, fixed string) {
	c.t.Helper()
	err := c.s.b.Sources.Tx(c.t.Context(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(c.t.Context(), "INSERT INTO pkg_rule VALUES(?,?,?,?,0)", system, cve, source, fixed); err != nil {
			return err
		}
		return vault.Stamp(c.t.Context(), tx, "pkg:"+system, "1")
	})
	if err != nil {
		c.t.Fatal(err)
	}
}

// fixedLines: host, product, versions, how many, and how it ended, the latest first.
func (c *client) fixedLines(host string) string {
	c.t.Helper()
	b, _ := json.Marshal(c.expect(200, "GET", "/api/fixed?host="+strings.ReplaceAll(host, " ", "+"), ""))
	var d struct{ Groups []fixedGroup }
	if err := json.Unmarshal(b, &d); err != nil {
		c.t.Fatal(err)
	}
	var out []string
	for _, g := range d.Groups {
		state := ""
		if g.Waiting {
			state = " waiting"
		} else if g.Back != "" {
			state = " back"
		}
		if g.ByHand {
			state += " by hand"
		}
		out = append(out, g.Host+" "+g.Product+" "+g.Old+">"+g.New+" "+strings.Join(g.CVEs, ",")+state)
	}
	return strings.Join(out, "; ")
}

func (c *client) fixedAre(host, want string) {
	c.t.Helper()
	if s := c.fixedLines(host); s != want {
		c.t.Fatalf("%q instead of %q", s, want)
	}
}

func TestWhatWasFixed(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	c.patch("ubuntu:24.04", "openssl", "CVE-2026-0001", "3.0.13-0ubuntu3.1")
	c.patch("ubuntu:24.04", "openssl", "CVE-2026-0002", "3.0.13-0ubuntu3.2")
	c.expect(200, "POST", "/api/sources/custom", `{"name":"Own","format":"csv","text":"cve,product,versions,note\nCVE-2026-0003,redis,< 8.1,x\nCVE-2026-0003,traefik,< 9,x"}`)
	e, other := c.host("web 1"), c.host("web 2")
	e.join()
	other.join()
	send := func(h *host, openssl, redis string) {
		t.Helper()
		i := example()
		i.Place.Packages["openssl"] = openssl
		i.Products[1].Version = redis
		h.expect(204, channel.ReportPath, i)
	}
	send(e, "3.0.13-0ubuntu3", "8.0.1")
	send(other, "3.0.13-0ubuntu3", "8.0.1")
	c.fixedAre("", "") // the first report fixes nothing
	send(e, "3.0.13-0ubuntu3.1", "8.0.2")
	c.fixedAre("web 1", "web 1 openssl 3.0.13-0ubuntu3>3.0.13-0ubuntu3.1 CVE-2026-0001") // still in the other host, and redis is still affected
	c.fixedAre("web 2", "")

	// A decision or a change in the lists is not a fix.
	c.expect(200, "POST", "/api/decisions", `{"row":{"cve":"CVE-2026-0003","component":"web 1","state":"accepted","reason":"m","date":"2026-01-01","expires":"`+inSixMonths+`","view":""}}`)
	send(e, "3.0.13-0ubuntu3.1", "8.0.2")
	c.fixedAre("web 2", "")
	if s := c.fixedLines("web 1"); strings.Contains(s, "0003") {
		t.Fatal(s)
	}

	// Uninstalled.
	i := example()
	i.Place.Packages["openssl"] = "3.0.13-0ubuntu3"
	i.Products = i.Products[:1]
	other.expect(204, channel.ReportPath, i)
	c.fixedAre("web 2", "web 2 redis 8.0.1> CVE-2026-0003")

	// It goes back to the old version, and is fixed again.
	send(e, "3.0.13-0ubuntu3", "8.0.2")
	if s := c.fixedLines("web 1"); !strings.Contains(s, "CVE-2026-0001 back") {
		t.Fatal(s)
	}
	send(e, "3.0.13-0ubuntu3.2", "8.0.2")
	c.fixedAre("web 1", "web 1 openssl 3.0.13-0ubuntu3>3.0.13-0ubuntu3.2 CVE-2026-0001,CVE-2026-0002")
	x := c.expect(200, "GET", "/api/fixed/export?host=web+1", "")
	if x["total"] != 2.0 || len(x["rows"].([]any)) != 2 {
		t.Fatal(x)
	}
}

// Moving to another release of the system: until its list arrives, nobody knows what is missing.
func TestFixedWaitsForTheList(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	c.patch("ubuntu:22.04", "openssl", "CVE-2026-0001", "3.0.2-5")
	c.patch("ubuntu:22.04", "curl", "CVE-2026-0002", "8-5")
	e := c.host("web")
	e.join()
	i := example()
	i.Place.Version, i.Place.Packages = "22.04", map[string]string{"openssl": "3.0.2-1", "curl": "8-1"}
	e.expect(204, channel.ReportPath, i)
	i.Place.Version, i.Place.Packages = "24.04", map[string]string{"openssl": "3.0.13-1", "curl": "9-1"}
	e.expect(204, channel.ReportPath, i)
	c.fixedAre("web", "web curl 8-1>9-1 CVE-2026-0002 waiting; web openssl 3.0.2-1>3.0.13-1 CVE-2026-0001 waiting")
	c.patch("ubuntu:24.04", "openssl", "CVE-2026-0001", "3.0.13-2") // still missing there
	if err := snapshotOf(t.Context(), c.s.b, model.Today()); err != nil {
		t.Fatal(err)
	}
	c.fixedAre("web", "web curl 8-1>9-1 CVE-2026-0002")
}

func TestFixedByHand(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	c.expect(200, "POST", "/api/sources/custom", `{"name":"Own","format":"csv","text":"cve,product,versions,note\nCVE-2026-0003,My Router,< 2,x"}`)
	edit := func(change map[string]any) {
		t.Helper()
		row := c.expect(200, "GET", "/api/state", "")["inventory"].([]any)[0].(map[string]any)
		delete(row, "host")
		original, fresh := map[string]any{}, map[string]any{}
		for _, k := range []string{"id", "product", "version", "component", "environment", "exposure", "seen", "note", "origin", "locked"} {
			original[k], fresh[k] = row[k], row[k]
		}
		for k, v := range change {
			fresh[k] = v
		}
		b, _ := json.Marshal(map[string]any{"row": fresh, "original": original})
		c.expect(200, "POST", "/api/inventory", string(b))
	}
	c.expect(200, "POST", "/api/inventory", `{"row":{"product":"unlisted:My Router","version":"1","component":"router","environment":"","exposure":"internal","seen":"2026-01-01","note":"","origin":""}}`)
	edit(map[string]any{"product": "unlisted:Another"}) // a correction fixes nothing
	c.fixedAre("", "")
	edit(map[string]any{"product": "unlisted:My Router"})
	edit(map[string]any{"version": "2"})
	if s := c.fixedLines(""); !strings.Contains(s, "1>2 CVE-2026-0003 by hand") {
		t.Fatal(s)
	}
}

func TestWhyItIsNoLongerThere(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	c.patch("ubuntu:24.04", "openssl", "CVE-2026-0001", "3.0.13-0ubuntu3.1")
	e := c.host("web")
	e.join()
	i := example()
	e.expect(204, channel.ReportPath, i)
	i.Place.Packages["openssl"] = "3.0.13-0ubuntu3.1"
	e.expect(204, channel.ReportPath, i)
	err := c.s.b.Tx(t.Context(), func(tx *sql.Tx) error {
		for day, rows := range map[string][][3]string{"2026-01-01": {{"CVE-2026-0001", "openssl", "3.0.13-0ubuntu3"}, {"CVE-2026-0005", "redis", "8.0.1"}, {"CVE-2026-0006", "nginx", "1"}}, "2026-01-02": {{"CVE-2026-0009", "x", "1"}}} {
			for _, r := range rows {
				if _, err := tx.ExecContext(t.Context(), "INSERT INTO snapshot VALUES(?,?,?,?,3)", day, r[0], r[1], r[2]); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(t.Context(), "INSERT INTO day_summary VALUES(?,3,?)", day, len(rows)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	why := map[string]string{}
	for _, x := range c.expect(200, "GET", "/api/state", "")["history"].(map[string]any)["changes"].([]any) {
		m := x.(map[string]any)
		w, _ := m["why"].(string)
		why[m["cve"].(string)] = w
	}
	if why["CVE-2026-0001"] != "fixed" || why["CVE-2026-0005"] != "lists" || why["CVE-2026-0006"] != "gone" || why["CVE-2026-0009"] != "" {
		t.Fatal(why)
	}
}

func TestPace(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	e := c.host("web")
	e.join()
	// What the agent is told, as an answer to a path.
	told := func(path string, body any, listens bool) (every, asked string) {
		t.Helper()
		b, _ := json.Marshal(body)
		r, _ := newRequest(t.Context(), "https://"+e.c.Addresses[0]+path, string(b))
		if listens {
			r.Header.Set(channel.PaceHeader, "")
		}
		x, err := e.web.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		x.Body.Close()
		if x.StatusCode != 204 {
			t.Fatal(path, x.StatusCode)
		}
		return x.Header.Get(channel.PaceHeader), x.Header.Get(channel.AskedHeader)
	}
	told(channel.ReportPath, example(), false)
	c.expect(400, "POST", "/api/agents/pace", `{"host":"web","every":60}`) // an earlier agent would not listen
	c.expect(400, "POST", "/api/agents/ask", `{"host":"web"}`)
	if n, asked := told(channel.ReportPath, example(), true); n != "360" || asked != "" {
		t.Fatal(n, asked)
	}
	c.expect(400, "POST", "/api/agents/pace", `{"host":"web","every":1}`)
	c.expect(409, "POST", "/api/agents/pace", `{"host":"nobody","every":60}`)
	c.expect(400, "POST", "/api/settings", `{"reports":7}`)
	c.expect(200, "POST", "/api/settings", `{"reports":720}`)
	if n, _ := told(channel.CheckPath, struct{}{}, true); n != "720" {
		t.Fatal(n)
	}
	c.expect(200, "POST", "/api/agents/pace", `{"host":"web","every":15}`)
	c.expect(200, "POST", "/api/agents/ask", `{"host":"web"}`)
	for range 2 { // asking does not use it up: only the report does
		if n, asked := told(channel.CheckPath, struct{}{}, true); n != "15" || asked == "" {
			t.Fatal(n, asked)
		}
	}
	if _, asked := told(channel.ReportPath, example(), true); asked != "" {
		t.Fatal("still asked for")
	}
	c.expect(200, "POST", "/api/agents/close", "{}")
	c.expect(400, "POST", "/api/agents/ask", `{"host":"web"}`)
	// Nobody else can ask.
	c.expect(200, "POST", "/api/agents/open", "{}")
	stranger := c.host("other")
	stranger.expect(403, channel.CheckPath, struct{}{})

	// A slow host is not left out when the identity of Sugaar is renewed.
	c.expect(200, "POST", "/api/agents/pace", `{"host":"web","every":1440}`)
	if d, err := stragglers(context.Background(), c.s.b); err != nil || d < 28*time.Hour {
		t.Fatal(d, err)
	}
}

func newRequest(ctx context.Context, address, body string) (*http.Request, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(body))
	if err == nil {
		r.Header.Set("Content-Type", "application/json")
	}
	return r, err
}
