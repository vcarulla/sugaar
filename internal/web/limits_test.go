package web

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vcarulla/sugaar/internal/channel"
	"github.com/vcarulla/sugaar/internal/report"
)

// A host that is connected can lie about itself, but not use up the memory or the disk.

func rowsOf(c *client) int {
	c.t.Helper()
	return len(c.expect(200, "GET", "/api/state", "")["inventory"].([]any))
}

func flood(round, n int, name string) *report.Report {
	i := example()
	i.Scopes, i.Products = []string{"os"}, i.Products[:1]
	for k := range n {
		i.Products = append(i.Products, report.Product{Origin: fmt.Sprintf("docker/x%d-%d", round, k), Name: name, Version: fmt.Sprintf("1.%d", k), Active: true})
	}
	return i
}

func TestAHostCannotAddWithoutEnd(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	e := c.host("h1")
	e.join()
	for round := range 3 {
		e.expect(204, channel.ReportPath, flood(round, 500, "redis"))
	}
	if n := rowsOf(c); n != 51 {
		t.Fatal(n, "rows instead of 50 and the system")
	}
	d := c.expect(200, "GET", "/api/state", "")
	if s := fmt.Sprint(d["agents"]); !strings.Contains(s, "were left out") {
		t.Error("it does not say that some were left out:", s)
	}
	// Changing what they are does not get around it.
	i := flood(0, 50, "traefik")
	e.expect(204, channel.ReportPath, i)
	for k := range i.Products[1:] {
		i.Products[k+1].Origin = fmt.Sprintf("docker/y-%d", k)
		i.Products[k+1].Name = "redis"
	}
	e.expect(204, channel.ReportPath, i)
	e.expect(204, channel.ReportPath, flood(0, 50, "redis"))
	d = c.expect(200, "GET", "/api/state", "")
	redis := 0
	for _, f := range d["inventory"].([]any) {
		if f.(map[string]any)["product"] == "redis" {
			redis++
		}
	}
	if redis != 50 {
		t.Error(redis, "of the same product")
	}
	// What is gone makes room in the same report.
	i = flood(9, 50, "redis")
	i.Scopes = []string{"os", "docker"}
	e.expect(204, channel.ReportPath, i)
	if s := inventory(c.expect(200, "GET", "/api/state", "")); strings.Count(s, "docker/x9-") != 50 || strings.Count(s, "docker/") != 50 {
		t.Error("it did not replace them:", s)
	}
}

func TestDisconnectingCanDeleteTheInventory(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	for _, h := range []string{"h1", "h2"} {
		e := c.host(h)
		e.join()
		e.expect(204, channel.ReportPath, example())
	}
	c.expect(200, "POST", "/api/agents/remove", `{"host":"h1","data":true}`)
	if s := inventory(c.expect(200, "GET", "/api/state", "")); s != "h2/os=24.04/internal h2/docker/redis=8.0.1/unknown" {
		t.Error(s)
	}
	for _, q := range []string{"SELECT count(*) FROM place", "SELECT count(*) FROM base"} {
		var n int
		if err := c.s.b.QueryRowContext(t.Context(), q).Scan(&n); err != nil || n != 1 {
			t.Error(q, n, err)
		}
	}
	c.expect(200, "POST", "/api/agents/remove", `{"host":"h2"}`)
	if rowsOf(c) != 2 {
		t.Error("it deleted without being asked")
	}
}

func TestEmptyItemsAreRejectedUnread(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	e := c.host("h1")
	e.join()
	n, m := e.send(channel.ReportPath, map[string]any{"scopes": make([]string, report.MaxItems+10)})
	if n != 400 || !strings.Contains(m, "too many items") {
		t.Fatal(n, m)
	}
}

func TestReportsAndRenewalsHaveALimit(t *testing.T) {
	n, now := &network{}, time.Now()
	for range reportsInARow {
		if !n.spend("h1", now) {
			t.Fatal("it stopped too early")
		}
	}
	if n.spend("h1", now) || n.spend("h1", now.Add(-time.Hour)) || !n.spend("h2", now) {
		t.Fatal("wrong limit")
	}
	if !n.spend("h1", now.Add(time.Minute)) || n.spend("h1", now.Add(time.Minute)) {
		t.Fatal("one a minute")
	}

	c := startTest(t)
	c.enrolled()
	e := c.host("h1")
	e.join()
	next := map[string]string{"next": strings.Repeat("a", 64)}
	renewed := func(ago time.Duration) {
		t.Helper()
		if _, err := c.s.b.ExecContext(t.Context(), "UPDATE agent SET renewed=? WHERE host='h1'", time.Now().Add(-ago).Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}
	renewed(time.Hour)
	e.expect(429, channel.RenewPath, next)
	renewed(renewalWait + time.Hour)
	e.expect(204, channel.RenewPath, next)
}
