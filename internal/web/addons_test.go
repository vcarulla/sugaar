package web

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/vcarulla/sugaar/internal/msg"
)

type fakeAddon struct {
	turns int
	panic bool
}

func (*fakeAddon) About() (string, msg.M, msg.M) { return "fake", msg.Text("Fake"), msg.Text("Test") }
func (*fakeAddon) Page() []byte                  { return []byte("//fake") }
func (*fakeAddon) State(k *Keep) (any, error)    { var n int; err := k.Get("n", &n); return n, err }
func (*fakeAddon) Do(h *AddonHost, action string, r *http.Request) (any, error) {
	return nil, h.Tx(r.Context(), func(k *Keep) error {
		if err := k.Log(msg.Text("fake"), msg.Text(action)); err != nil {
			return err
		}
		return k.Set("n", len(action))
	})
}
func (f *fakeAddon) Turn(ctx context.Context, h *AddonHost, _ time.Time) error {
	f.turns++
	if f.panic {
		panic("broken")
	}
	_, err := h.Look(ctx)
	return err
}

func TestAddonIsOptional(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	f := &fakeAddon{}
	c.s.addons = []*addon{{Addon: f, id: "fake", name: msg.Text("Fake")}}
	one := func() map[string]any {
		return c.expect(200, "GET", "/api/state", "")["addons"].([]any)[0].(map[string]any)
	}
	c.s.TurnAddons(t.Context(), time.Now())
	if x := one(); x["added"] != false || x["data"] != nil || f.turns != 0 {
		t.Fatal("it ran without being added:", x, f.turns)
	}
	c.expect(400, "POST", "/api/addons/fake/abc", `{}`)
	c.expect(400, "POST", "/api/addons", `{"action":"remove","id":"fake"}`)
	c.expect(400, "POST", "/api/addons", `{"action":"add","id":"other"}`)
	c.expect(400, "POST", "/api/addons", `{"action":"x","id":"fake"}`)
	c.expect(200, "POST", "/api/addons", `{"action":"add","id":"fake"}`)
	c.expect(400, "POST", "/api/addons", `{"action":"add","id":"fake"}`)
	c.expect(200, "POST", "/api/addons/fake/abc", `{}`)
	c.expect(400, "POST", "/api/addons/other/abc", `{}`)
	c.s.TurnAddons(t.Context(), time.Now())
	if x := one(); x["data"] != 3.0 || f.turns != 1 {
		t.Fatal(x, f.turns)
	}
	f.panic = true
	c.s.TurnAddons(t.Context(), time.Now()) // it does not take the program with it, nor stay locked
	f.panic = false
	c.s.TurnAddons(t.Context(), time.Now())
	if f.turns != 3 {
		t.Error(f.turns)
	}
	c.expect(200, "POST", "/api/addons", `{"action":"remove","id":"fake"}`)
	// Whatever was halfway cannot leave anything after it was removed.
	if err := (&Keep{ctx: t.Context(), q: c.s.b, id: "fake"}).Set("n", 9); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := c.s.b.QueryRowContext(t.Context(), "SELECT count(*) FROM addon").Scan(&n); err != nil || n != 0 {
		t.Error("something was left:", n, err)
	}
	c.token = ""
	c.expect(401, "POST", "/api/addons/fake/abc", `{}`)
}

func TestKeepIsSeparate(t *testing.T) {
	c := startTest(t)
	for _, x := range []string{"a", "b"} {
		if _, err := c.s.b.ExecContext(t.Context(), "INSERT INTO addon VALUES(?,'','')", x); err != nil {
			t.Fatal(err)
		}
	}
	a, b := &Keep{ctx: t.Context(), q: c.s.b, id: "a"}, &Keep{ctx: t.Context(), q: c.s.b, id: "b"}
	if err := a.Set("x%", "secret"); err != nil {
		t.Fatal(err)
	}
	var s string
	all, err := b.All("")
	if e := b.Get("x%", &s); e != nil || err != nil || s != "" || len(all) != 0 {
		t.Error("one sees what is of another:", s, all, e, err)
	}
	if all, _ := a.All("x%"); len(all) != 1 {
		t.Error(all)
	}
	if a.Set("", 1) == nil {
		t.Error("the mark of being added can be overwritten")
	}
}
