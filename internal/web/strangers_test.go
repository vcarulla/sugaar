package web

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vcarulla/sugaar/internal/channel"
)

func TestStrangers(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	e := c.host("web 1")
	see := func() (string, []any) {
		t.Helper()
		d := c.expect(200, "GET", "/api/state", "")
		return d["mark"].(string), d["agents"].(map[string]any)["strangers"].([]any)
	}
	call := func(server string) error {
		t.Helper()
		id, err := channel.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		conf, err := channel.FromAgent(id, server)
		if err != nil {
			t.Fatal(err)
		}
		w := &http.Client{Transport: &http.Transport{TLSClientConfig: conf, DisableKeepAlives: true}}
		r, err := w.Post("https://"+e.c.Addresses[0]+channel.ReportPath, "application/json", strings.NewReader("{}"))
		if err == nil {
			r.Body.Close()
		}
		return err
	}
	// One that knows this Sugaar but is not connected is refused as always, without this notice.
	if err := call(e.c.Server); err != nil {
		t.Fatal(err)
	}
	before, xs := see()
	if len(xs) != 0 {
		t.Fatal(xs)
	}
	// One that looks for another refuses to talk, and the page finds out.
	if err := call(strings.Repeat("ab", 32)); err == nil || !strings.Contains(err.Error(), "not the server") {
		t.Fatal(err)
	}
	after, xs := see()
	if len(xs) != 1 || xs[0].(map[string]any)["address"] != "127.0.0.1" || after == before {
		t.Fatal(xs, before, after)
	}
	if m := c.expect(200, "GET", "/api/task", "")["mark"]; m != after {
		t.Fatal("the page would refresh forever", m, after)
	}
	// Insisting does not make the page refresh over and over.
	_ = call(strings.Repeat("cd", 32))
	if again, xs := see(); again != after || len(xs) != 1 {
		t.Fatal(again, after, xs)
	}
	// Once that address gets in, the notice goes away.
	e.join()
	if _, xs := see(); len(xs) != 0 {
		t.Fatal(xs)
	}
}

func TestStrangersAreLimited(t *testing.T) {
	x, start := &strangers{}, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range 500 {
		x.note(fmt.Sprintf("10.0.%d.%d", i/250, i%250), start.Add(time.Duration(i)*time.Second))
	}
	xs, _ := x.list(start.Add(500 * time.Second))
	if len(xs) != maxStrangers || xs[0].Address != "10.0.1.249" || xs[maxStrangers-1].Address != "10.0.1.230" {
		t.Fatal(len(xs), xs)
	}
	_, n := x.list(start.Add(500 * time.Second))
	if xs, m := x.list(start.Add(4 * time.Hour)); len(xs) != 0 || m == n {
		t.Fatal("they did not expire", xs)
	}
	x.forget("nothing") // does not break
}

func TestLooksElsewhere(t *testing.T) {
	a, b, other := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 32)
	for name, want := range map[string]bool{"": false, "10.0.0.1": false, "my-mac.local": false, a[:32]: false, b[:32]: false, other: true,
		strings.ToUpper(other): false, other + "c": false, "<script>": false, strings.Repeat("c", 31) + "'": false} {
		if got := (&identities{current: a, previous: b}).looksElsewhere(name); got != want {
			t.Error(name, got)
		}
	}
	if !(&identities{current: a}).looksElsewhere(b[:32]) {
		t.Error("an identity that is no longer used")
	}
}
