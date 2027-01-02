package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/vcarulla/sugaar/internal/vault"
	"github.com/vcarulla/sugaar/internal/web"
)

// installation is a whole Sugaar with the add-on, and a Telegram that writes down what it gets.
type installation struct {
	t        *testing.T
	b        *vault.Vault
	s        *web.Server
	http     http.Client
	base     string
	token    string
	received []string
	fails    bool
}

func (x *installation) post(code int, path string, body any) string {
	x.t.Helper()
	b, _ := json.Marshal(body)
	r, _ := http.NewRequest("POST", x.base+"/api/"+path, bytes.NewReader(b))
	r.Header.Set("X-Sugaar", x.token)
	r.Header.Set("Content-Type", "application/json")
	a, err := x.http.Do(r)
	if err != nil {
		x.t.Fatal(err)
	}
	defer a.Body.Close()
	out, _ := io.ReadAll(a.Body)
	if a.StatusCode != code {
		x.t.Fatalf("%s: %d instead of %d: %.300s", path, a.StatusCode, code, out)
	}
	return string(out)
}

func (x *installation) exec(q string, args ...any) {
	x.t.Helper()
	if _, err := x.b.ExecContext(x.t.Context(), q, args...); err != nil {
		x.t.Fatal(err)
	}
}

type fields = map[string]any

// turn runs one and gives what arrived.
func (x *installation) turn(now time.Time) string {
	x.received = nil
	x.s.TurnAddons(x.t.Context(), now)
	return strings.Join(x.received, "\n---\n")
}

func (x *installation) source(name, csv string) {
	x.post(200, "sources/custom", fields{"id": 0, "name": name, "format": "csv", "address": "", "text": csv, "accept": ""})
}

func start(t *testing.T) *installation {
	keyring.MockInit()
	dir := t.TempDir()
	b, err := vault.Open(t.Context(), dir, vault.NewKeyring(dir, ""))
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	x := &installation{t: t, b: b, http: http.Client{Jar: jar}}
	telegram := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var d struct{ Text string }
		json.NewDecoder(r.Body).Decode(&d)
		if x.fails {
			w.WriteHeader(500)
			return
		}
		if strings.HasSuffix(r.URL.Path, "sendMessage") {
			x.received = append(x.received, d.Text)
		}
		io.WriteString(w, `{"ok":true,"result":[]}`)
	}))
	t.Cleanup(telegram.Close)
	sender = Sender{Base: telegram.URL}
	ctx, stop := context.WithCancel(context.Background())
	if x.s, err = web.New(ctx, b, 0); err != nil {
		t.Fatal(err)
	}
	end := make(chan struct{})
	go func() { x.s.Serve(ctx); close(end) }()
	t.Cleanup(func() { stop(); <-end; b.Close() })
	base, code, _ := strings.Cut(x.s.Address(), "/#signup=")
	x.base = base
	var d struct{ Token string }
	json.Unmarshal([]byte(x.post(200, "signup", fields{"code": code, "user": "ana", "password": "quite a long password"})), &d)
	x.token = d.Token
	if _, err := b.Sources.ExecContext(t.Context(), "INSERT INTO meta VALUES('index','x',1)"); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"web1", "web2"} {
		x.post(200, "inventory", fields{"row": fields{"product": "nginx", "version": "1.28.0", "component": h, "environment": "", "exposure": "internet", "seen": "2026-01-01", "note": ""}})
	}
	return x
}

func TestAlerts(t *testing.T) {
	x, now := start(t), time.Now()
	x.source("before", "cve,product,versions,exploited\nCVE-2026-10001,nginx,,yes\n")
	if s := x.turn(now); s != "" {
		t.Fatal("it was not added and it sent:", s)
	}
	x.post(200, "addons", fields{"action": "add", "id": "alerts"})
	bad := func(action string, f fields) { t.Helper(); x.post(400, "addons/alerts/"+action, f) }
	bad("telegram", fields{"token": "x", "chat": "5", "language": "en"})
	bad("telegram", fields{"token": token, "chat": "5; x", "language": "en"})
	bad("telegram", fields{"token": token, "chat": "5", "language": "../x"})
	bad("off", fields{"channel": "telegram"})
	bad("off", fields{"channel": "x"})
	bad("nothing", fields{})
	bad("email", fields{"server": "a b", "port": 587, "from": "a@b.com", "to": []string{"a@b.com"}, "language": "en"})
	for _, level := range []any{0, 4, -1, "1", nil} {
		bad("options", fields{"level": level, "hosts": true, "lists": true, "detail": true, "language": "en"})
	}
	// If the test does not get there, it is not saved.
	x.fails = true
	bad("telegram", fields{"token": token, "chat": "5", "language": "en"})
	x.fails = false
	bad("off", fields{"channel": "telegram"})

	if s := x.post(200, "addons/alerts/telegram", fields{"token": token, "chat": "5", "language": "en"}); strings.Contains(s, token) || !strings.Contains(s, `"chat":"5"`) {
		t.Fatal("the page received the token, or not the chat")
	}
	if len(x.received) != 1 || !strings.Contains(x.received[0], "test message") {
		t.Fatal(x.received)
	}
	if s := x.turn(now); s != "" {
		t.Fatal("what was already there was told:", s)
	}
	x.source("news", "cve,product,versions,exploited\nCVE-2026-10002,nginx,,yes\n")
	if s := x.turn(now); s != "Sugaar: 1 vulnerability, new or more urgent\nP1: 1\nOpen Sugaar to see everything." {
		t.Fatalf("%q", s)
	}
	if s := x.turn(now); s != "" {
		t.Fatal("twice:", s)
	}
	// With names, and grouped by host.
	x.post(200, "addons/alerts/options", fields{"level": 2, "hosts": true, "lists": true, "detail": true, "language": "en"})
	x.source("more", "cve,product,versions,exploited\nCVE-2026-10003,nginx,,yes\n")
	if s := x.turn(now); !strings.Contains(s, "P1 CVE-2026-10003: ") || !strings.Contains(s, " on 2 hosts") || strings.Contains(s, "10002") {
		t.Fatalf("%q", s)
	}
	// Without a connection it waits, and is sent once.
	x.source("offline", "cve,product,versions,exploited\nCVE-2026-10004,nginx,,yes\n")
	x.fails = true
	x.turn(now)
	x.fails = false
	if s := x.turn(now.Add(10 * time.Second)); s != "" {
		t.Error("it did not wait before trying again:", s)
	}
	if s := x.turn(now.Add(2 * time.Minute)); strings.Count(s, "10004") != 1 {
		t.Errorf("%q", s)
	}
	if s := x.turn(now.Add(4 * time.Minute)); s != "" {
		t.Error("again:", s)
	}
	// Too old: it is given up on, and said.
	x.source("lost", "cve,product,versions,exploited\nCVE-2026-10005,nginx,,yes\n")
	x.fails = true
	x.turn(now.Add(5 * time.Minute))
	x.fails = false
	if s := x.turn(now.Add(60 * time.Hour)); strings.Contains(s, "10005") {
		t.Errorf("%q", s)
	}
	if s := x.post(200, "addons/alerts/options", fields{"level": 2, "hosts": true, "lists": true, "detail": false, "language": "en"}); !strings.Contains(s, `"lost":1`) {
		t.Error("what was lost is not said")
	}

	x.post(200, "addons/alerts/off", fields{"channel": "telegram"})
	x.source("off", "cve,product,versions,exploited\nCVE-2026-10006,nginx,,yes\n")
	if s := x.turn(now); s != "" {
		t.Error("turned off and it sent:", s)
	}
	x.post(200, "addons", fields{"action": "remove", "id": "alerts"})
	var n int
	if err := x.b.QueryRowContext(t.Context(), "SELECT count(*) FROM addon").Scan(&n); err != nil || n != 0 {
		t.Error("something was left:", n, err)
	}
	var log string
	if err := x.b.QueryRowContext(t.Context(), "SELECT group_concat(action||detail) FROM log").Scan(&log); err != nil || strings.Contains(log, token) || !strings.Contains(log, "alerts: turned on") {
		t.Error("the log:", log, err)
	}
}

func TestHostsAndLists(t *testing.T) {
	x, now := start(t), time.Now()
	x.post(200, "addons", fields{"action": "add", "id": "alerts"})
	x.post(200, "addons/alerts/telegram", fields{"token": token, "chat": "5", "language": "en"})
	x.post(200, "addons/alerts/options", fields{"level": 1, "hosts": true, "lists": true, "detail": true, "language": "en"})
	agent := func(host string, seen time.Time) {
		x.exec("INSERT OR REPLACE INTO agent(host, fingerprint, enrolled, seen, program, platform, notices, uncatalogued) VALUES(?, ?, '', ?, '', '', '[]', '[]')", host, host, seen.Format(time.RFC3339))
	}
	agent("web1", now)
	x.turn(now)
	x.exec("INSERT INTO suspicion(time, host, kind, detail, times) VALUES('2026-01-01', ?, 'identity', '[]', 1)", "web2\nP1: fake")
	if s := x.turn(now); !strings.Contains(s, "To review in web2 P1: fake: an old identity was used.") {
		t.Errorf("a name started a line of its own: %q", s)
	}
	// Sugaar has just opened: a host may simply not have found it.
	agent("web1", now.Add(-48*time.Hour))
	if s := x.turn(now); s != "" {
		t.Error(s)
	}
	later := now.Add(10 * time.Hour)
	if s := x.turn(later); !strings.Contains(s, "web1 has not reported") {
		t.Errorf("%q", s)
	}
	if s := x.turn(later); s != "" {
		t.Error("twice:", s)
	}
	agent("web1", later) // it is back; if it goes silent again, that is news
	x.turn(later)
	if s := x.turn(later.Add(30 * time.Hour)); !strings.Contains(s, "web1 has not reported") {
		t.Errorf("%q", s)
	}
}

// One that reports once a day is not silent for having missed one.
func TestSilentDependsOnThePace(t *testing.T) {
	x, now := start(t), time.Now()
	x.post(200, "addons", fields{"action": "add", "id": "alerts"})
	x.post(200, "addons/alerts/telegram", fields{"token": token, "chat": "5", "language": "en"})
	x.post(200, "addons/alerts/options", fields{"level": 1, "hosts": true, "lists": true, "detail": true, "language": "en"})
	for host, fingerprint := range map[string]string{"web1": "web1", "mine": "local"} { // this computer does not count
		x.exec("INSERT INTO agent(host, fingerprint, enrolled, seen, program, platform, notices, uncatalogued) VALUES(?, ?, '', ?, '', '', '[]', '[]')", host, fingerprint, now.Format(time.RFC3339))
	}
	x.exec("INSERT INTO pace(host, every, listens) VALUES('web1', 1440, 1)")
	x.turn(now)
	if s := x.turn(now.Add(90 * time.Hour)); s != "" {
		t.Errorf("too early: %q", s)
	}
	if s := x.turn(now.Add(97 * time.Hour)); !strings.Contains(s, "web1 has not reported") || strings.Contains(s, "mine") {
		t.Errorf("%q", s)
	}
}

func TestCompose(t *testing.T) {
	xs := []item{}
	for i := range 30 {
		xs = append(xs, item{priority: 1 + i%2, cve: fmt.Sprint("CVE-2026-", 10000+i), product: "a", host: "h"})
	}
	m := compose(xs, true, time.Now())
	if len(m.Lines) != 2+maxLines+2 || m.Lines[0].String() != "P1: 15" || m.Lines[len(m.Lines)-2].String() != "And 20 more." {
		t.Error(m.Lines)
	}
	for _, l := range compose(xs, false, time.Now()).Lines {
		if s := l.String(); strings.Contains(s, "CVE") || strings.Contains(s, "h:") {
			t.Error("without names, it carried one:", s)
		}
	}
}

func TestPageIsWellWritten(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is needed to check the page")
	}
	if out, err := exec.CommandContext(t.Context(), node, "--check", "page.js").CombinedOutput(); err != nil {
		t.Errorf("%s", out)
	}
}

// A host that is still silent when Sugaar is opened again was already told.
func TestSilentHostIsToldOnce(t *testing.T) {
	x, now := start(t), time.Now()
	x.post(200, "addons", fields{"action": "add", "id": "alerts"})
	x.post(200, "addons/alerts/telegram", fields{"token": token, "chat": "5", "language": "en"})
	x.post(200, "addons/alerts/options", fields{"level": 1, "hosts": true, "lists": true, "detail": true, "language": "en"})
	x.turn(now)
	x.exec("INSERT INTO agent(host, fingerprint, enrolled, seen, program, platform, notices, uncatalogued) VALUES('web1', 'web1', '', ?, '', '', '[]', '[]')", now.Add(-48*time.Hour).Format(time.RFC3339))
	later := now.Add(10 * time.Hour)
	if s := x.turn(later); !strings.Contains(s, "web1 has not reported") {
		t.Fatalf("%q", s)
	}
	x.turn(now) // as if it had just been opened
	if s := x.turn(later); s != "" {
		t.Error("twice:", s)
	}
}
