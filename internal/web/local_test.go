package web

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/vcarulla/sugaar/internal/channel"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/report"
	"github.com/vcarulla/sugaar/internal/vault"
)

func mac(ps ...report.Product) func(context.Context, string) (*report.Report, error) {
	return func(context.Context, string) (*report.Report, error) {
		return &report.Report{Schema: report.Schema, Platform: "darwin/arm64", Scopes: []string{"os", "app", "brew"}, Notices: []msg.M{},
			Products: append([]report.Product{{Origin: "os", Name: "macos", Version: "27.3.1", Active: true}}, ps...)}, nil
	}
}

func program(origin, title, version string, hints ...string) report.Product {
	return report.Product{Origin: origin, Title: title, Version: version, Active: true, Hints: hints}
}

func TestThisComputer(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	ctx := t.Context()
	inventory := func() string {
		s := []string{}
		for _, x := range c.expect(200, "GET", "/api/state", "")["inventory"].([]any) {
			f := x.(map[string]any)
			s = append(s, f["product"].(string)+" "+f["version"].(string)+" "+f["exposure"].(string))
		}
		return strings.Join(s, ", ")
	}
	c.s.reader = mac(program("app/us.zoom.xos", "zoom.us", "7.1.5"), program("app/com.home.Editor", "Editor", "2.0", "home"),
		program("brew/curl", "curl", "8.9.0"), program("brew/nobody", "nobody", "1.0", "x"))

	// Without the lists it only recognizes what Sugaar already knows. Looking saves nothing.
	r := c.expect(200, "POST", "/api/local/review", `{}`)
	b, _ := json.Marshal([]any{r["has_list"], r["uncatalogued"], r["saved"], len(r["products"].([]any))})
	if string(b) != `[false,["Editor","nobody"],false,3]` || inventory() != "" {
		t.Fatal(string(b), inventory())
	}
	c.expect(400, "POST", "/api/local/save", `{"host":"../x"}`)
	c.expect(200, "POST", "/api/local/save", `{"host":"my mac","skip":["brew/curl"]}`)
	if s := inventory(); s != "macos 27.3.1 internal, zoom 7.1.5 internal" {
		t.Fatal(s)
	}
	c.expect(400, "POST", "/api/local/save", `{"host":"other name"}`)

	// Once the list arrives the rest is recognized, and what was unticked stays out.
	for _, q := range []string{"INSERT INTO product(part, vendor, name, cves, key) VALUES('a', 'home', 'editor', 3, 'editor')",
		"INSERT INTO meta VALUES('index', '1', 1)"} {
		if _, err := c.s.b.Sources.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if c.s.rereadLocal(ctx, localEvery) {
		t.Error("it read it too early")
	}
	if !c.s.rereadLocal(ctx, 0) || inventory() != "macos 27.3.1 internal, zoom 7.1.5 internal, a:home:editor 2.0 internal" {
		t.Fatal(inventory())
	}

	// A correction by hand is respected; what was uninstalled leaves.
	if _, err := c.s.b.ExecContext(ctx, "UPDATE inventory SET product='a:other_one:editor' WHERE product='a:home:editor'"); err != nil {
		t.Fatal(err)
	}
	c.s.reader = mac(program("app/com.home.Editor", "Editor", "2.1", "home"))
	if !c.s.rereadLocal(ctx, 0) || inventory() != "macos 27.3.1 internal, a:other_one:editor 2.1 internal" {
		t.Fatal(inventory())
	}

	// A host that reports through its agent cannot be overwritten, nor impersonated.
	e := c.host("remote")
	e.join()
	c.expect(200, "POST", "/api/agents/remove", `{"host":"my mac"}`)
	c.expect(400, "POST", "/api/local/save", `{"host":"remote"}`)
	if c.s.rereadLocal(ctx, 0) {
		t.Error("it kept reading it after disconnecting")
	}
}

// What the host reads cannot be changed by hand while connected; afterwards it can.
func TestLockedFields(t *testing.T) {
	ctx := t.Context()
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	a := c.host("h1")
	a.join()
	a.expect(204, channel.ReportPath, example())
	row := func() model.Row {
		td, err := model.Read(ctx, c.s.b)
		if err != nil || len(td.Inventory) == 0 {
			t.Fatal(err, td)
		}
		return td.Inventory[0]
	}
	send := func(code int, f, before model.Row) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"row": f, "original": before})
		c.expect(code, "POST", "/api/inventory", string(b))
	}
	before := row()
	if !strings.Contains(before.Locked, "version") {
		t.Fatal(before)
	}
	f := before
	f.Version, f.Locked, f.Origin = "99.1", "", "" // not even by claiming it is not locked
	send(400, f, before)
	f = before
	f.Exposure, f.Note, f.Locked = "internet", "published", ""
	send(200, f, before)
	if x := row(); x.Exposure != "internet" || x.Locked != before.Locked {
		t.Fatal(x)
	}
	c.expect(200, "POST", "/api/agents/remove", `{"host":"h1"}`)
	before = row()
	f = before
	f.Version = "99.1"
	send(200, f, before)
}

// A new system needs its list: neither saving during a download nor after it may wait for the next turn.
func TestNewSystemIsDownloaded(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	began, finish := make(chan bool, 10), make(chan bool)
	c.s.download = func(context.Context, *vault.Vault, bool, []string, func(msg.M), func(int, int)) ([]msg.M, error) {
		began <- true
		<-finish
		return nil, nil
	}
	c.s.reader = mac()
	idle := func() {
		t.Helper()
		for range 500 {
			if !c.s.readTask().Active {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("it does not finish")
	}
	c.s.Update(false, nil)
	<-began
	c.expect(200, "POST", "/api/local/save", `{"host":"mac"}`)
	finish <- true
	<-began // once more, for what was saved meanwhile
	finish <- true
	idle()
	c.expect(200, "POST", "/api/local/save", `{"host":"mac"}`)
	<-began
	finish <- true
	idle()
	c.s.NoUpdate()
	c.expect(200, "POST", "/api/local/save", `{"host":"mac"}`)
	if c.s.readTask().Active || len(began) > 0 {
		t.Error("it downloaded without permission")
	}
}
