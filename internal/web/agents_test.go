package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vcarulla/sugaar/internal/channel"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/report"
)

type host struct {
	t   *testing.T
	c   channel.Code
	web *http.Client
}

func (c *client) host(name string) *host {
	c.t.Helper()
	c.s.network.mu.Lock()
	port := c.s.network.port
	c.s.network.mu.Unlock()
	if port == 0 {
		port = freePort(c.t)
	}
	p, _ := json.Marshal(map[string]any{"host": name, "address": "127.0.0.1", "port": port})
	d := c.expect(200, "POST", "/api/agents/invite", string(p))
	code, err := channel.ReadCode(d["code"].(string))
	if err != nil {
		c.t.Fatal(err)
	}
	id, err := channel.NewIdentity()
	if err != nil {
		c.t.Fatal(err)
	}
	conf, err := channel.FromAgent(id, code.Server)
	if err != nil {
		c.t.Fatal(err)
	}
	return &host{c.t, code, &http.Client{Transport: &http.Transport{TLSClientConfig: conf, DisableKeepAlives: true}}}
}

func (e *host) send(path string, x any) (int, string) {
	e.t.Helper()
	b, _ := json.Marshal(x)
	r, err := e.web.Post("https://"+e.c.Addresses[0]+path, "application/json", bytes.NewReader(b))
	if err != nil {
		e.t.Fatal(err)
	}
	defer r.Body.Close()
	var d struct{ Error msg.M }
	json.NewDecoder(r.Body).Decode(&d)
	return r.StatusCode, d.Error.String()
}

func (e *host) expect(code int, path string, x any) {
	e.t.Helper()
	if n, m := e.send(path, x); n != code {
		e.t.Fatalf("%s: %d instead of %d: %s", path, n, code, m)
	}
}

func (e *host) join() {
	e.t.Helper()
	e.expect(204, channel.JoinPath, map[string]string{"token": e.c.Token})
}

func example() *report.Report {
	return &report.Report{Schema: report.Schema, Agent: "test", Platform: "linux/amd64", Scopes: []string{"os", "pkg", "docker"},
		Place: &model.Place{Distro: "ubuntu", Version: "24.04", Packages: map[string]string{"openssl": "3.0.13-0ubuntu3"}},
		Products: []report.Product{{Origin: "os", Name: "ubuntu", Version: "24.04", Active: true},
			{Origin: "docker/redis", Name: "redis", Version: "8.0.1", Active: true, Base: "debian", BaseVer: "12"},
			{Origin: "docker/traefik", Name: "traefik", Version: "3.1.0"}}}
}

func inventory(d map[string]any) string {
	var s []string
	for _, f := range d["inventory"].([]any) {
		m := f.(map[string]any)
		s = append(s, m["origin"].(string)+"="+m["version"].(string)+"/"+m["exposure"].(string))
	}
	return strings.Join(s, " ")
}

func TestAgentReports(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	e := c.host("web 1")
	e.expect(403, channel.ReportPath, example()) // before joining
	e.join()
	e.expect(403, channel.JoinPath, map[string]string{"token": e.c.Token}) // single use
	i := example()
	e.expect(204, channel.ReportPath, i)
	d := c.expect(200, "GET", "/api/state", "")
	if s := inventory(d); s != "web 1/os=24.04/internal web 1/docker/redis=8.0.1/unknown" {
		t.Fatal(s)
	}
	// What a person decided stays; what is gone leaves; what cannot be read keeps its version.
	f, _ := json.Marshal(d["inventory"].([]any)[1])
	c.expect(200, "POST", "/api/inventory/batch", `{"action":"exposure","exposure":"internal","selected":[`+string(f)+`]}`)
	i.Products[1].Version = ""
	i.Products[2].Active = true
	e.expect(204, channel.ReportPath, i)
	if s := inventory(c.expect(200, "GET", "/api/state", "")); s != "web 1/os=24.04/internal web 1/docker/redis=8.0.1/internal web 1/docker/traefik=3.1.0/unknown" {
		t.Fatal(s)
	}
	// A note from before there was a limit cannot stop the report, nor be lost.
	old := strings.Repeat("n", 400)
	if _, err := c.s.b.ExecContext(t.Context(), "UPDATE inventory SET note=?", old); err != nil {
		t.Fatal(err)
	}
	e.expect(204, channel.ReportPath, i)
	if n := c.expect(200, "GET", "/api/state", "")["inventory"].([]any)[1].(map[string]any)["note"]; n != old {
		t.Fatal(n)
	}
	i.Products = i.Products[:1]
	i.Scopes = []string{"os"} // Docker did not answer: nothing is deleted
	e.expect(204, channel.ReportPath, i)
	if s := inventory(c.expect(200, "GET", "/api/state", "")); !strings.Contains(s, "redis") {
		t.Fatal(s)
	}
	i.Scopes = []string{"os", "docker"}
	e.expect(204, channel.ReportPath, i)
	if s := inventory(c.expect(200, "GET", "/api/state", "")); s != "web 1/os=24.04/internal" {
		t.Fatal(s)
	}
	// Someone who is not signed in: their programs stay, and the ones for everyone do not.
	shared, own := report.Product{Origin: "win/zoom", Title: "Zoom", Version: "6.1.0", Active: true}, report.Product{Origin: "win/zoom#user", Title: "Zoom", Version: "6.0.0", Active: true}
	i.Products, i.Scopes = append(i.Products[:1:1], shared, own), []string{"os", "win", "win-user"}
	e.expect(204, channel.ReportPath, i)
	i.Products, i.Scopes = i.Products[:1], []string{"os", "win"}
	e.expect(204, channel.ReportPath, i)
	if s := inventory(c.expect(200, "GET", "/api/state", "")); strings.Contains(s, "win/zoom=") || !strings.Contains(s, "win/zoom#user=") {
		t.Fatal(s)
	}
	i.Scopes = []string{"os", "win", "win-user"}
	e.expect(204, channel.ReportPath, i)
	if s := inventory(c.expect(200, "GET", "/api/state", "")); s != "web 1/os=24.04/internal" {
		t.Fatal(s)
	}
	c.expect(200, "POST", "/api/agents/remove", `{"host":"web 1"}`)
	e.expect(403, channel.ReportPath, i)
}

func TestAgentLeavesOtherHostsAlone(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	a, b := c.host("web"), c.host("web2")
	a.join()
	b.join()
	a.expect(204, channel.ReportPath, example())
	b.expect(204, channel.ReportPath, example())
	empty := example()
	empty.Products = empty.Products[:1]
	a.expect(204, channel.ReportPath, empty)
	if s := inventory(c.expect(200, "GET", "/api/state", "")); strings.Contains(s, "web/docker") || !strings.Contains(s, "web2/docker/redis") {
		t.Fatal(s)
	}
	for name, breakIt := range map[string]func(*report.Report){
		"other host":   func(i *report.Report) { i.Products[1].Origin = "../web2/docker/redis" },
		"fixed origin": func(i *report.Report) { i.Place.Origin = "web2/os" },
		"repeated":     func(i *report.Report) { i.Products[2].Origin = i.Products[1].Origin },
		"product":      func(i *report.Report) { i.Products[1].Name = "invented" },
		"version":      func(i *report.Report) { i.Products[1].Version = "1<script>" },
		"long version": func(i *report.Report) { i.Products[1].Version = strings.Repeat("9", 5000) },
		"pkg":          func(i *report.Report) { i.Place.Packages["a b"] = "1" },
		"notice":       func(i *report.Report) { i.Notices = []msg.M{msg.Text("a\nb")} },
		"growing":      func(i *report.Report) { i.Notices = []msg.M{msg.T("{a}{a}{a}", "a", msg.T("{a}{a}", "a", "x"))} },
		"terminal": func(i *report.Report) {
			i.Notices = []msg.M{{ID: "{items}", Args: map[string]any{"items": []msg.M{msg.Text("a"), msg.Text("b")}, "sep": "\x1b[31m"}}}
		},
		"format":      func(i *report.Report) { i.Schema = 99 },
		"no packages": func(i *report.Report) { i.Place.Packages = nil },
	} {
		i := example()
		breakIt(i)
		c.s.network.mu.Lock()
		c.s.network.allowance = nil // here it is the content that counts
		c.s.network.mu.Unlock()
		if n, m := a.send(channel.ReportPath, i); n != 400 || m == "" {
			t.Errorf("%s: %d %s", name, n, m)
		}
	}
	if n, _ := a.send(channel.ReportPath, map[string]any{"sort": strings.Repeat("x", report.MaxBytes)}); n < 400 {
		t.Error("it accepted a huge report")
	}
}

func TestChannel(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	e := c.host("web")
	dir := e.c.Addresses[0]
	// Without a certificate you do not get past the handshake.
	k, err := tls.Dial("tcp", dir, &tls.Config{InsecureSkipVerify: true})
	if err == nil {
		k.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err = k.Read(make([]byte, 1)); err == nil {
			t.Error("it accepted a connection without a certificate")
		}
		k.Close()
	}
	// A server other than the one in the code receives nothing.
	stranger, _ := channel.NewIdentity()
	conf, _ := channel.FromAgent(stranger, strings.Repeat("0", 64))
	if k, err := tls.Dial("tcp", dir, conf); err == nil {
		k.Close()
		t.Error("the agent accepted another server")
	}
	// The interface cannot be reached through this port.
	r, err := e.web.Get("https://" + dir + "/api/session")
	if err != nil || r.StatusCode != 404 {
		t.Error(err, r)
	}
	// Expired.
	if err := c.s.b.Tx(context.Background(), func(tx *sql.Tx) error { _, err := tx.Exec("UPDATE invitation SET expires=1"); return err }); err != nil {
		t.Fatal(err)
	}
	e.expect(403, channel.JoinPath, map[string]string{"token": e.c.Token})
	c.expect(400, "POST", "/api/agents/invite", `{"host":"a/b","address":"127.0.0.1","port":9000}`)
	c.expect(400, "POST", "/api/agents/invite", `{"host":"a","address":"http://x","port":9000}`)
	c.expect(200, "POST", "/api/agents/close", `{}`)
	if k, err := net.DialTimeout("tcp", dir, time.Second); err == nil {
		k.Close()
		t.Error("the port stayed open")
	}
}

func TestInternal(t *testing.T) {
	for ip, ok := range map[string]bool{"10.1.1.1": true, "192.168.0.9": true, "100.100.1.1": true, "::1": true, "fd00::1": true,
		"8.8.8.8": false, "100.128.0.1": false, "172.32.0.1": false, "2001:4860::1": false} {
		if channel.Internal(net.ParseIP(ip)) != ok {
			t.Error(ip)
		}
	}
}

func TestBadCode(t *testing.T) {
	for _, s := range []string{"", "SUGAAR-", "SUGAAR-e30", "x", channel.Code{Server: strings.Repeat("a", 64), Token: "t", Addresses: []string{"x/y:1"}}.String()} {
		if _, err := channel.ReadCode(s); err == nil {
			t.Errorf("it accepted %q", s)
		}
	}
}

// "web" cannot take over what was entered by hand for "web 2", even if "web 2" has not reported.
func TestAgentIgnoresSimilarNames(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	for _, comp := range []string{"web 2", "web (cache)"} {
		c.expect(200, "POST", "/api/inventory", `{"row":{"product":"redis","version":"7.0","component":"`+comp+
			`","environment":"HOME","exposure":"internal","seen":"2026-01-01","note":"","origin":""}}`)
	}
	c.host("web 2")
	e := c.host("web")
	e.join()
	e.expect(204, channel.ReportPath, example())
	d := c.expect(200, "GET", "/api/state", "")
	by := map[string]string{}
	for _, f := range d["inventory"].([]any) {
		m := f.(map[string]any)
		if m["product"] == "redis" {
			by[m["component"].(string)] = m["origin"].(string) + "=" + m["version"].(string)
		}
	}
	if len(by) != 2 || by["web 2"] != "=7.0" || by["web (cache)"] != "web/docker/redis=8.0.1" {
		t.Fatal(by)
	}
}

// Someone on the network who is not connected cannot stop the reports of the others.
func TestStrangersDoNotTakeSlots(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	e := c.host("web")
	e.join()
	stranger, _ := channel.NewIdentity()
	conf, _ := channel.FromAgent(stranger, e.c.Server)
	for i := range 8 { // twice the slots, with requests that never end
		k, err := tls.Dial("tcp", e.c.Addresses[0], conf)
		if err != nil {
			t.Fatal(err)
		}
		defer k.Close()
		path := []string{channel.ReportPath, channel.JoinPath}[i%2]
		if _, err := k.Write([]byte("POST " + path + " HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n{")); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	e.web.Timeout = 5 * time.Second
	e.expect(204, channel.ReportPath, example())
}

func TestConnectionLimit(t *testing.T) {
	l := &internalOnly{}
	open := func(ip string) *conn { a, _ := net.Pipe(); return l.take(a, ip) }
	known := open("10.0.0.1")
	recognize(context.WithValue(t.Context(), connectionKey{}, known))
	first := open("10.0.0.1")
	for range maxPerAddress - 2 {
		open("10.0.0.1")
	}
	if open("10.0.0.1") != nil {
		t.Error("it went past the limit per address")
	}
	for i := len(l.opened); i < maxConns; i++ {
		open(fmt.Sprintf("10.0.%d.%d", 1+i/8, i%8))
	}
	// Full of strangers: a new one comes in and the oldest stranger leaves.
	fresh := open("10.9.9.9")
	if fresh == nil || len(l.opened) != maxConns || !slices.Contains(l.opened, known) || slices.Contains(l.opened, first) {
		t.Error("the oldest stranger had to leave")
	}
	first.Close() // closing one that already left does not count twice
	fresh.Close()
	if len(l.opened) != maxConns-1 {
		t.Error(len(l.opened))
	}
}

// freePort avoids those the system hands out for outgoing connections, which may be taken meanwhile.
func freePort(t *testing.T) int {
	t.Helper()
	for range 50 {
		p := 20000 + rand.IntN(10000)
		if l, err := net.Listen("tcp4", ":"+strconv.Itoa(p)); err == nil {
			l.Close()
			return p
		}
	}
	t.Fatal("there are no free ports")
	return 0
}
