package web

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/schedule"
)

func (c *client) announced() string {
	c.t.Helper()
	n, _ := c.expect(200, "GET", "/api/state", "")["newer"].(map[string]any)
	if n == nil {
		return ""
	}
	return fmt.Sprint(n["version"], " ", n["security"])
}

func TestNewVersions(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	publish := func(rs ...feeds.Release) {
		t.Helper()
		if err := c.s.saveReleases(t.Context(), rs); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when, want string) {
		t.Helper()
		if got := c.announced(); got != want {
			t.Errorf("%s: %q, expected %q", when, got, want)
		}
	}
	choose := func(x string) { t.Helper(); c.expect(200, "POST", "/api/settings", `{"news":"`+x+`"}`) }

	publish(feeds.Release{Version: "9.0.0"})
	check("a build without a version", "")
	c.s.Program("0.1.2", "abc")
	check("a big one", "9.0.0 false")

	publish(feeds.Release{Version: "0.1.3"}, feeds.Release{Version: "0.1.2", Security: true}, feeds.Release{Version: "0.1.1", Security: true})
	check("a small one, by default", "")
	choose(newsAll)
	check("a small one, with all", "0.1.3 false")
	choose(newsImportant)
	publish(feeds.Release{Version: "0.1.4"}, feeds.Release{Version: "0.1.3", Security: true})
	check("the last one includes the security fix of the one before", "0.1.4 true")
	c.expect(200, "POST", "/api/news/dismiss", `{"version":"0.1.4"}`)
	check("dismissed", "")
	publish(feeds.Release{Version: "0.1.5"}, feeds.Release{Version: "0.1.4"}, feeds.Release{Version: "0.1.3", Security: true})
	check("after dismissing, a small one says nothing", "")
	publish(feeds.Release{Version: "0.2.0"})
	check("after dismissing, a big one does", "0.2.0 false")
	choose(newsNone)
	check("never", "")

	for _, bad := range []string{`{"news":"x"}`, `{"news":""}`, `{"news":1}`} {
		c.expect(400, "POST", "/api/settings", bad)
	}
	for _, bad := range []string{`{}`, `{"version":"<b>"}`, `{"version":"1"}`} {
		c.expect(400, "POST", "/api/news/dismiss", bad)
	}
	if s := c.expect(200, "GET", "/api/session", ""); s["version"] != "0.1.2" || s["build"] != "abc" {
		t.Error(s)
	}
}

func TestWhenNewVersionsAreLookedFor(t *testing.T) {
	c := startTest(t)
	asked := 0
	c.s.releases = func(context.Context) ([]feeds.Release, error) { asked++; return nil, errors.New("no connection") }
	now, auto := time.Now(), options{News: newsImportant, Updates: schedule.S{Mode: schedule.Auto}}
	look := func(o options, tu *turns, now time.Time) int {
		asked = 0
		c.s.lookForReleases(t.Context(), o, tu, now)
		c.s.wg.Wait()
		return asked
	}
	if look(auto, &turns{}, now) != 0 {
		t.Error("asked without having a version")
	}
	c.s.Program("0.1.2", "")
	never, manual := auto, auto
	never.News, manual.Updates.Mode = newsNone, schedule.Manual
	if look(never, &turns{}, now) != 0 || look(manual, &turns{}, now) != 0 {
		t.Error("asked when nobody wanted it")
	}
	var tu turns
	if look(auto, &tu, now) != 1 || look(auto, &tu, now.Add(time.Hour)) != 0 || look(auto, &tu, now.Add(25*time.Hour)) != 1 {
		t.Error("it should ask once a day, also after an error")
	}
}
