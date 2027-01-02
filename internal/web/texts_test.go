package web

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/vcarulla/sugaar/internal/texts"
)

// withText are requests with text a person can write. A new route with text goes here.
var withText = map[string]string{
	"inventory":             `{"row":{"product":"unlisted:Uno","version":"1","component":"h1","environment":"","exposure":"internal","seen":"2026-01-01","note":"n","origin":"","locked":""}}`,
	"decisions":             `{"row":{"cve":"CVE-2026-0001","component":"h1","state":"mitigated","reason":"m","date":"2026-01-01","expires":"` + inSixMonths + `","view":""}}`,
	"decisions/batch":       `{"action":"decide","state":"mitigated","reason":"m","date":"2026-01-01","expires":"` + inSixMonths + `","selected":[{"cve":"CVE-2026-0002","component":"h1","view":""}]}`,
	"inventory/batch":       `{"action":"exposure","exposure":"internal","selected":[{"product":"x"}]}`,
	"card":                  `{"host":"h1","owner":"r","importance":"medium","note":"n","environment":"Home"}`,
	"sources":               `{"id":"kev","disabled":false,"address":"https://a.test/x"}`,
	"sources/custom":        `{"name":"One","format":"csv","address":"","text":"cve,exploited\nCVE-2026-0001,yes\n","accept":""}`,
	"log/export":            `{"from":"2026-01-01","until":""}`,
	"import":                `{"text":"product,version,host\nMy Program,1,h1\n"}`,
	"import/review":         `{"text":"product,version,host\nMy Program,1,h1\n"}`,
	"agents/invite/renew":   `{"host":"h2","address":"10.0.0.1","environment":"","port":80}`,
	"agents/invite":         `{"host":"h2","address":"10.0.0.1","environment":"","port":80}`, // invalid port: it opens nothing
	"agents/remove":         `{"host":"nobody"}`,
	"agents/pace":           `{"host":"nobody","every":60}`,
	"agents/ask":            `{"host":"nobody"}`,
	"suspicions/review":     `{"id":1,"times":1,"host":"x","kind":"x"}`,
	"local/save":            `{"host":"","environment":"","skip":["x"]}`, // no name: it does not read this computer
	"password":              `{"current":"bad_one","new":"another long password"}`,
	"sources/custom/remove": `{"id":99}`,
	"language":              `{"code":"es"}`,
	"languages":             `{"text":"x"}`,
	"languages/include":     `{"code":"xx"}`,
	"languages/remove":      `{"code":"xx"}`,
	"settings":              `{"updates":{"mode":"week","every":0,"week":[1],"times":["10:00"]}}`,
	"settings/view":         `{"summary":5,"findings":50,"tables":0,"period":"90","theme":"dark","picture":true}`,
	"addons":                `{"action":"add","id":"x"}`,
	"news/dismiss":          `{"version":"0.1.3"}`,
	"program/update":        `{"version":"0.1.3"}`,
	"settings/environments": `{"action":"add","name":"North","to":"","order":["x"]}`,
}

// variants of a request, with each text replaced one at a time.
func variants(x any, by string, use func(where string)) {
	var running func(x any, where string, put func(any))
	running = func(x any, where string, put func(any)) {
		switch v := x.(type) {
		case string:
			put(by)
			use(where)
			put(v)
		case map[string]any:
			for k, y := range v {
				running(y, where+"."+k, func(z any) { v[k] = z })
			}
		case []any:
			for i, y := range v {
				running(y, fmt.Sprint(where, "[", i, "]"), func(z any) { v[i] = z })
			}
		}
	}
	running(x, "", func(any) {})
}

func TestAllTexts(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	c.expect(200, "POST", "/api/inventory", withText["inventory"])
	send := func(path string, body any) int {
		b, _ := json.Marshal(body)
		code, _, _ := c.ask("POST", "/api/"+path, string(b))
		return code
	}
	tables := func() (n int) {
		if err := c.s.b.QueryRowContext(t.Context(), "SELECT count(*) FROM sqlite_master").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before, tested := tables(), 0
	for path, base := range withText {
		var x any
		if err := json.Unmarshal([]byte(base), &x); err != nil {
			t.Fatal(path, err)
		}
		for _, bad := range []string{`'; DROP TABLE inventory; --`, `" OR 1=1 --`, `<script>alert(1)</script>`, "a\x00b", "\u202egnp.exe", `=cmd|'/c calc'!A1`,
			"%s%n%x", "../../etc/passwd", "{{7*7}}${7*7}", strings.Repeat("\u0301", 300), "\\", "\n\r\t", "null"} {
			variants(x, bad, func(where string) {
				tested++
				if code := send(path, x); code >= 500 {
					t.Errorf("%s%s with %q: %d", path, where, bad, code)
				}
			})
		}
		// Too long: rejected, except where the text is a whole file.
		variants(x, strings.Repeat("a", 20_000), func(where string) {
			tested++
			if code := send(path, x); (code < 400 || code >= 500) && where != ".row.locked" { // the server decides that
				t.Errorf("%s%s accepted 20,000 letters: %d", path, where, code)
			}
		})
	}
	if n := tables(); n != before {
		t.Error("the database changed", before, n)
	}
	e := c.expect(200, "GET", "/api/state", "")
	b, _ := json.Marshal(e)
	for _, bad := range []string{"\u202e", `\u0000`} {
		if i := strings.Index(string(b), bad); i >= 0 {
			t.Errorf("an invisible character was saved: %q", b[max(0, i-150):min(len(b), i+50)])
		}
	}
	t.Log(tested, "checks on", len(withText), "paths")
}

// Every route that receives something is in the list above, or here because it carries no text.
func TestNoRouteUnchecked(t *testing.T) {
	withoutText := []string{"update", "local/review", "agents/open", "agents/close", "logout", "signup", "login", "language", "quit", "program/restart", "settings/startup"}
	files, _ := filepath.Glob("*.go")
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`(?:POST |change\(")/api/([a-z/]+)"`).FindAllStringSubmatch(string(b), -1) {
			n++
			if _, has := withText[m[1]]; !has && !slices.Contains(withoutText, m[1]) {
				t.Error("unchecked texts in", m[1])
			}
		}
	}
	if n < 30 {
		t.Error("only found", n, "routes: the way of writing them changed")
	}
}

// The page's limits are the server's, or lower. And no text field is left without a limit.
func TestPageLimits(t *testing.T) {
	js := ""
	for name, body := range pageFiles() {
		if strings.HasSuffix(name, ".js") {
			js += string(body) + "\n"
		}
	}
	maximums := map[string]int{"note": texts.HostNote, "reason": texts.Reason, "version": texts.Version, "component": texts.Host, "environment": texts.Environment,
		"owner": texts.Owner, "host": 100, "address": 500, "name": 60, "cve": 28, "user": 64, "t": 100}
	n := 0
	for _, r := range []string{`field\("(\w+)"[^\n]*?(?:'([^'\n]*)'|` + "`([^`\n]*)`" + `|"(required)")`, `<(?:input|textarea)[^>]*? name="(\w+)"([^>]*(?:\$\{[^}]*\}[^>]*)*)>`} {
		for _, m := range regexp.MustCompile(r).FindAllStringSubmatch(js, -1) {
			if strings.Contains(m[0], `type="date"`) || strings.Contains(m[0], `type="time"`) || strings.Contains(m[0], `type="password"`) || strings.Contains(m[0], `type="checkbox"`) ||
				strings.Contains(m[0], `type="number"`) || strings.Contains(m[0], `type="hidden"`) || strings.Contains(m[0], "readonly") && !strings.Contains(m[0], "maxlength") || m[1] == "${n}" {
				continue
			}
			n++
			l := regexp.MustCompile(`maxlength="(\d+)"`).FindStringSubmatch(m[0])
			if l == nil {
				t.Errorf("no limit: %.120s", m[0])
				continue
			}
			v, _ := strconv.Atoi(l[1])
			if max, has := maximums[m[1]]; !has || v > max {
				t.Errorf("%s: the page allows %d and the server %d", m[1], v, max)
			}
		}
	}
	if n < 12 {
		t.Error("only found", n, "fields: the way of writing them changed")
	}
	t.Log(n, "fields")
}
