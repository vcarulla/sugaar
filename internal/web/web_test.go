package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

func init() { memory = 64 }

const testPassword = "quite a long password"

// said is a message as the page would show it in English.
func said(x any) string {
	b, _ := json.Marshal(x)
	var m msg.M
	if json.Unmarshal(b, &m) != nil {
		return string(b)
	}
	return m.String()
}

type client struct {
	t     *testing.T
	s     *Server
	http  *http.Client
	token string
}

func (c *client) ask(method, path, body string, changes ...func(*http.Request)) (int, map[string]any, http.Header) {
	c.t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	p, _ := http.NewRequest(method, "http://"+c.s.hosts[0]+path, r)
	p.Header.Set("X-Sugaar", c.token)
	for _, f := range changes {
		f(p)
	}
	x, err := c.http.Do(p)
	if err != nil {
		c.t.Fatal(err)
	}
	defer x.Body.Close()
	b, _ := io.ReadAll(x.Body)
	var d map[string]any
	json.Unmarshal(b, &d)
	return x.StatusCode, d, x.Header
}

func (c *client) expect(code int, method, path, body string, changes ...func(*http.Request)) map[string]any {
	c.t.Helper()
	n, d, _ := c.ask(method, path, body, changes...)
	if n != code {
		c.t.Fatalf("%s %s: %d instead of %d: %v", method, path, n, code, d["error"])
	}
	return d
}

// findings are the rows of the list, decided or not.
func (c *client) findings() []any {
	c.t.Helper()
	return c.expect(200, "GET", "/api/findings/export?decided=1", "")["rows"].([]any)
}

func startTest(t *testing.T) *client {
	keyring.MockInit()
	dir := t.TempDir()
	b, err := vault.Open(t.Context(), dir, vault.NewKeyring(dir, ""))
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	s, err := New(ctx, b, 0)
	if err != nil {
		t.Fatal(err)
	}
	s.download = func(context.Context, *vault.Vault, bool, []string, func(msg.M), func(int, int)) ([]msg.M, error) {
		return nil, nil // the tests do not go to the internet
	}
	end := make(chan struct{})
	go func() { s.Serve(ctx); close(end) }()
	t.Cleanup(func() { stop(); <-end; b.Close() })
	return other(t, s)
}

func other(t *testing.T, s *Server) *client {
	j, _ := cookiejar.New(nil)
	return &client{t, s, &http.Client{Jar: j}, ""}
}

func (c *client) enrolled() {
	c.t.Helper()
	d := c.expect(200, "POST", "/api/signup", `{"code":"`+c.s.access.pending()+`","user":"ana","password":"`+testPassword+`"}`)
	c.token = d["token"].(string)
}

func TestSignupOnceAndWithCode(t *testing.T) {
	c := startTest(t)
	code := c.s.access.pending()
	c.expect(403, "POST", "/api/signup", `{"code":"","user":"eva","password":"`+testPassword+`"}`)
	c.expect(400, "POST", "/api/signup", `{"code":"`+code+`","user":"eva","password":"short"}`)
	c.enrolled()
	c.expect(400, "POST", "/api/signup", `{"code":"`+code+`","user":"eva","password":"`+testPassword+`"}`)
	c.expect(400, "POST", "/api/signup", `{"code":"","user":"eva","password":"`+testPassword+`"}`)
	c.expect(200, "GET", "/api/state", "")
}

func TestNothingVisibleWithoutSession(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	paths := map[string]string{"/api/state": "GET", "/api/task": "GET", "/api/refresh": "GET", "/api/findings": "GET", "/api/refresh/findings": "GET", "/api/host": "GET",
		"/api/refresh/host": "GET", "/api/findings/keys": "GET", "/api/findings/export": "GET", "/api/vulnerability": "GET", "/api/fixed": "GET", "/api/refresh/fixed": "GET", "/api/fixed/export": "GET"}
	for _, r := range []string{"update", "password", "sources", "sources/custom", "sources/custom/remove", "import", "import/review", "log/export", "inventory", "inventory/batch", "decisions", "decisions/batch", "suspicions/review", "agents/open", "card", "agents/invite", "agents/invite/renew", "agents/remove", "agents/close", "agents/pace", "agents/ask", "local/review", "local/save", "language", "languages", "languages/include", "languages/remove", "settings", "settings/view", "settings/environments", "settings/startup", "quit", "news/dismiss", "program/update", "program/restart", "addons", "addons/x/y"} {
		paths["/api/"+r] = "POST"
	}
	for r, m := range paths {
		other(t, c.s).expect(401, m, r, map[string]string{"POST": "{}"}[m])
		// Nor with the cookie but without the token: other ports can see the cookie.
		c.expect(401, m, r, map[string]string{"POST": "{}"}[m], func(p *http.Request) { p.Header.Del("X-Sugaar") })
	}
	c.expect(200, "POST", "/api/logout", "{}")
	c.expect(401, "GET", "/api/state", "")
}

func TestOtherSitesAreRejected(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	c.expect(403, "GET", "/api/session", "", func(p *http.Request) { p.Host = "bad.example" })
	c.expect(403, "GET", "/", "", func(p *http.Request) { p.Host = "bad.example" })
	for k, v := range map[string]string{"Origin": "http://bad.example", "Sec-Fetch-Site": "cross-site"} {
		c.expect(403, "POST", "/api/update", "{}", func(p *http.Request) { p.Header.Set(k, v) })
	}
	_, _, h := c.ask("GET", "/", "")
	if !strings.Contains(h.Get("Content-Security-Policy"), "script-src 'self';") {
		t.Error("the content policy is missing")
	}
}

func TestThrottlesAttempts(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	x := other(t, c.s)
	for range freeFailures {
		x.expect(403, "POST", "/api/login", `{"user":"ana","password":"bad_one"}`)
	}
	x.expect(429, "POST", "/api/login", `{"user":"ana","password":"`+testPassword+`"}`)
	c.s.access.mu.Lock()
	c.s.access.until = time.Time{}
	c.s.access.mu.Unlock()
	x.expect(200, "POST", "/api/login", `{"user":"ana","password":"`+testPassword+`"}`)
}

func TestSessionExpiresAndPasswordChangeClosesOthers(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	x := other(t, c.s)
	x.token = x.expect(200, "POST", "/api/login", `{"user":"ana","password":"`+testPassword+`"}`)["token"].(string)
	x.expect(200, "GET", "/api/state", "")
	c.expect(403, "POST", "/api/password", `{"current":"bad_one","new":"another long password"}`)
	c.expect(200, "POST", "/api/password", `{"current":"`+testPassword+`","new":"another long password"}`)
	x.expect(401, "GET", "/api/state", "")
	c.expect(200, "GET", "/api/state", "")
	c.s.access.mu.Lock()
	c.s.access.now = func() time.Time { return time.Now().Add(idleDuration + time.Minute) }
	c.s.access.mu.Unlock()
	c.expect(401, "GET", "/api/state", "")
}

func TestEdit(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	row := `{"product":"redis","version":"8.0","component":"h1","environment":"HOME","exposure":"internal","seen":"2026-01-01","note":"","origin":""}`
	e := c.expect(200, "POST", "/api/inventory", `{"row":`+row+`}`)
	saved, _ := json.Marshal(e["inventory"].([]any)[0])
	fresh := strings.Replace(row, "8.0", "8.2", 1)
	c.expect(200, "POST", "/api/inventory", `{"row":`+fresh+`,"original":`+string(saved)+`}`)
	// Someone else still sees the previous version: they cannot overwrite it.
	c.expect(409, "POST", "/api/inventory", `{"row":`+row+`,"original":`+string(saved)+`}`)
	c.expect(409, "POST", "/api/inventory", `{"original":`+string(saved)+`}`)
	c.expect(400, "POST", "/api/inventory", `{"row":`+strings.Replace(row, "redis", "invented", 1)+`}`)
	c.expect(400, "POST", "/api/inventory", `{}`)
	c.expect(400, "POST", "/api/card", `{"host":"not there","importance":"high"}`)
	e = c.expect(200, "POST", "/api/card", `{"host":"h1","importance":"high","owner":"Ana"}`)
	reg := e["log"].([]any)
	if a := reg[0].(map[string]any); a["user"] != "ana" || said(a["action"]) != "host: changed its card" {
		t.Error(a)
	}
	if len(reg) != 5 { // sign-up, sign-in and three changes: what was rejected is not there
		t.Error("log:", len(reg), reg)
	}
}

func TestBatchAllOrNothing(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	two := `[{"cve":"CVE-2026-0001","component":"h1"},{"cve":"CVE-2026-0002","component":"h1"}]`
	request := `{"action":"decide","state":"not_applicable","reason":"x","date":"2026-01-01","expires":"","selected":` + two + `}`
	c.expect(200, "POST", "/api/decisions/batch", request)
	e := c.expect(200, "POST", "/api/decisions/batch", request) // repeating does not duplicate
	if n := len(e["decisions"].([]any)); n != 2 {
		t.Fatal(n)
	}
	c.expect(400, "POST", "/api/decisions/batch", strings.Replace(strings.Replace(request, "0001", "0003", 1), "CVE-2026-0002", "?", 1))
	e = c.expect(200, "GET", "/api/state", "")
	one, _ := json.Marshal(e["decisions"].([]any)[:1])
	if len(e["decisions"].([]any)) != 2 {
		t.Fatal("it saved half of it")
	}
	e = c.expect(200, "POST", "/api/decisions/batch", `{"action":"delete","selected":`+string(one)+`}`)
	if len(e["decisions"].([]any)) != 1 {
		t.Fatal("it did not delete")
	}
	c.expect(409, "POST", "/api/decisions/batch", `{"action":"delete","selected":`+string(one)+`}`)
}

func TestImport(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	ok, _ := json.Marshal(map[string]string{"text": "\ufeffProduct;Version;Host;Exposure\r\nRedis;8.0;h1;Internal\r\n;;;\r\nnginx;1.28;h2;\r\n"})
	e := c.expect(200, "POST", "/api/import", string(ok))
	inv := e["inventory"].([]any)
	if len(inv) != 2 || inv[1].(map[string]any)["exposure"] != "unknown" || inv[0].(map[string]any)["product"] != "redis" {
		t.Fatal(inv)
	}
	c.expect(400, "POST", "/api/import", string(ok)) // all repeated
	wrong, _ := json.Marshal(map[string]string{"text": "product,version,host\npostgresql,17.2,h1\nnginx,1.2,\n"})
	if d := c.expect(400, "POST", "/api/import", string(wrong)); !strings.Contains(said(d["error"]), "Line 3") {
		t.Error(d)
	}
	if e := c.expect(200, "GET", "/api/state", ""); len(e["inventory"].([]any)) != 2 {
		t.Error("it imported half of it")
	}
	// What is unknown is not lost: it is left unassessed.
	odd, _ := json.Marshal(map[string]string{"text": "product,version,host\nMy Program,1,h1\n"})
	inv = c.expect(200, "POST", "/api/import", string(odd))["inventory"].([]any)
	if len(inv) != 3 || inv[2].(map[string]any)["product"] != "unlisted:My Program" {
		t.Fatal(inv)
	}
}

func TestReadImportRejects(t *testing.T) {
	for _, x := range []string{"", "a,b\n1,2", "product,version,host", "product,product,version,host\n", "product,version,host\n\"a"} {
		if _, err := model.ReadImport(x, nil); err == nil {
			t.Errorf("it accepted %q", x)
		}
	}
}

func TestSources(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	e := c.expect(200, "POST", "/api/sources", `{"id":"kev","disabled":true}`)
	if e["sources"].(map[string]any)["settings"].(map[string]any)["kev"].(map[string]any)["disabled"] != true {
		t.Error(e["sources"])
	}
	c.expect(400, "POST", "/api/sources", `{"id":"kev","address":"http://a.test/x"}`)
	c.expect(400, "POST", "/api/sources", `{"id":"nothing"}`)
	sheet := `{"name":"Supplier","format":"csv","text":"cve,product,versions,note\nCVE-2026-9999,My Program,< 2,<b>look</b>"}`
	c.expect(200, "POST", "/api/inventory", `{"row":{"product":"unlisted:My Program","version":"1","component":"h1","environment":"HOME","exposure":"internal","seen":"2026-01-01","note":"","origin":""}}`)
	c.expect(200, "POST", "/api/sources/custom", sheet)
	if len(c.findings()) != 1 || c.expect(200, "GET", "/api/vulnerability?cve=CVE-2026-9999", "")["detail"] == nil {
		t.Fatal(c.findings())
	}
	c.expect(400, "POST", "/api/sources/custom", sheet) // same name
	c.expect(400, "POST", "/api/sources/custom", strings.Replace(sheet, "Supplier", "N.V.D.", 1))
	c.expect(400, "POST", "/api/sources/custom", `{"name":"Another","format":"csv","address":"http://a.test/x"}`)
	// Replacing: a broken one leaves the previous as it was and an identical one logs nothing.
	changeFile := func(code int, text string) map[string]any {
		b, _ := json.Marshal(map[string]any{"id": 1, "text": text})
		return c.expect(code, "POST", "/api/sources/custom", string(b))
	}
	var original struct{ Text string }
	if err := json.Unmarshal([]byte(sheet), &original); err != nil {
		t.Fatal(err)
	}
	for _, broken := range []string{"", "hello", "cve,exploited\nCVE-2026-0001,maybe", "cve,note\nCVE-2026-0001,\"x", `[{"cve":1`} {
		changeFile(400, broken)
	}
	before := c.expect(200, "GET", "/api/state", "")
	if len(c.findings()) != 1 {
		t.Fatal("a broken file touched the previous one")
	}
	if e = changeFile(200, original.Text); len(e["log"].([]any)) != len(before["log"].([]any)) {
		t.Error("the same file was logged as a change")
	}
	if changeFile(200, "cve,product\nCVE-2026-7777,Other\n"); len(c.findings()) != 0 {
		t.Error("it did not replace", c.findings())
	}
	c.expect(200, "POST", "/api/sources/custom/remove", `{"id":1}`)
	if len(c.findings()) != 0 {
		t.Error("it kept having an effect after being removed")
	}
	c.expect(400, "POST", "/api/sources/custom/remove", `{"id":1}`)
}

// The totals of the lists are remembered: they have to change when the lists do, and only then.
func TestListTotals(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	rows := func() any {
		c.t.Helper()
		return c.expect(200, "GET", "/api/state", "")["sources"].(map[string]any)["kev"].(map[string]any)["rows"]
	}
	before := rows()
	add := func(cve string) {
		t.Helper()
		err := c.s.b.Sources.Tx(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.Exec("INSERT INTO kev(cve, added, ransomware, name, action, due) VALUES(?, '2026-01-01', '', '', '', '')", cve)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	add("CVE-2026-0001")
	if n := rows(); n == before || n != 1.0 {
		t.Error("old total after a download", before, n)
	}
	known := c.s.pictures.last.lists
	c.expect(200, "POST", "/api/inventory", `{"row":{"product":"nginx","version":"1","component":"h1","environment":"HOME","exposure":"internal","seen":"2026-01-01","note":"","origin":""}}`)
	if rows(); c.s.pictures.last.lists != known {
		t.Error("the lists were counted again without having changed")
	}
	c.expect(200, "POST", "/api/sources", `{"id":"kev","disabled":true}`)
	if n := rows(); n != 0.0 {
		t.Error("old total after turning it off", n)
	}
}
