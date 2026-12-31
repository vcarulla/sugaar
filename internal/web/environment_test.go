package web

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/vcarulla/sugaar/internal/channel"
	"github.com/vcarulla/sugaar/internal/model"
)

// The environment is chosen when creating the code and inherited by the host's products, including later ones.
func TestEnvironment(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	labels := func() map[string]bool {
		m := map[string]bool{}
		for _, x := range c.expect(200, "GET", "/api/state", "")["inventory"].([]any) {
			m[x.(map[string]any)["label"].(string)] = true
		}
		return m
	}
	only := func(wanted string) {
		t.Helper()
		if m := labels(); len(m) != 1 || !m[wanted] {
			t.Fatal(m, wanted)
		}
	}
	a := c.host("h1")
	if _, err := c.s.b.ExecContext(t.Context(), "UPDATE invitation SET environment='Staging'"); err != nil {
		t.Fatal(err)
	}
	a.join()
	a.expect(204, channel.ReportPath, example())
	only("Staging")

	// One can differ; when the host's changes, they all inherit again.
	td, err := model.Read(t.Context(), c.s.b)
	if err != nil {
		t.Fatal(err)
	}
	f := td.Inventory[0]
	f.Environment = "Testing"
	b, _ := json.Marshal(map[string]any{"row": f, "original": td.Inventory[0]})
	c.expect(200, "POST", "/api/inventory", string(b))
	if m := labels(); !m["Testing"] || !m["Staging"] {
		t.Fatal(m)
	}
	c.expect(200, "POST", "/api/card", `{"host":"h1","importance":"high","environment":"Production"}`)
	only("Production")
	a.expect(204, channel.ReportPath, example())
	only("Production")
	if td, _ = model.Read(t.Context(), c.s.b); td.Cards["h1"].Importance != "high" {
		t.Fatal(td.Cards)
	}
}

// Saving the same many times does not fill the log, and a note cannot break the database or be too long.
func TestSaveDuplicateAndNote(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	c.expect(200, "POST", "/api/import", `{"text":"product,version,host\nnginx,1.0,h1\n"}`)
	hostile := `'); DROP TABLE inventory;-- <img src=x onerror=alert(1)>`
	b, _ := json.Marshal(map[string]any{"host": "h1", "importance": "medium", "note": hostile})
	logs := func() (n int) {
		if err := c.s.b.QueryRowContext(t.Context(), "SELECT count(*) FROM log").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := logs()
	for range 20 {
		c.expect(200, "POST", "/api/card", string(b))
	}
	if n := logs() - before; n != 1 {
		t.Errorf("%d actions were logged", n)
	}
	td, err := model.Read(t.Context(), c.s.b)
	if err != nil || td.Cards["h1"].Note != hostile || len(td.Inventory) != 1 {
		t.Fatal(err, td)
	}
	b, _ = json.Marshal(map[string]any{"host": "h1", "importance": "medium", "note": strings.Repeat("a", 1001)})
	c.expect(400, "POST", "/api/card", string(b))
	before = logs()
	b, _ = json.Marshal(map[string]any{"row": td.Inventory[0], "original": td.Inventory[0]})
	c.expect(200, "POST", "/api/inventory", string(b))
	if logs() != before {
		t.Error("saving without changes must not be logged")
	}
}
