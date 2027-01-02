package web

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/vcarulla/sugaar/internal/i18n"
	"github.com/vcarulla/sugaar/internal/version"
)

func (c *client) languages() (list []languageInfo) {
	c.t.Helper()
	r, err := c.http.Get("http://" + c.s.hosts[0] + "/api/languages")
	if err != nil {
		c.t.Fatal(err)
	}
	defer r.Body.Close()
	if err := json.NewDecoder(r.Body).Decode(&list); err != nil {
		c.t.Fatal(err)
	}
	return list
}

func file(code, name, messages string) string {
	b, _ := json.Marshal(map[string]string{"text": `{"code":"` + code + `","name":"` + name + `","messages":{` + messages + `}}`})
	return string(b)
}

func TestLanguages(t *testing.T) {
	c := startTest(t)
	x := other(t, c.s) // before signing in the page already needs them
	if l := x.languages(); len(l) != 1 || l[0].Code != "en" || l[0].Custom || l[0].Translated != l[0].Total {
		t.Fatal(l)
	}
	x.expect(404, "GET", "/api/languages/es", "") // it comes with the program, but nobody added it
	c.enrolled()
	if xs := c.expect(200, "GET", "/api/state", "")["settings"].(map[string]any)["languages"].([]any); len(xs) != 2 || xs[0].(map[string]any)["code"] != "es" || xs[1].(map[string]any)["code"] != "eu" {
		t.Fatal(xs)
	}
	c.expect(400, "POST", "/api/language", `{"code":"es"}`)
	for _, code := range []string{"en", "fr", "", "../es", "es' OR '1'='1"} {
		b, _ := json.Marshal(map[string]string{"code": code})
		c.expect(400, "POST", "/api/languages/include", string(b))
	}
	c.expect(200, "POST", "/api/languages/include", `{"code":"es"}`)
	c.expect(400, "POST", "/api/languages/include", `{"code":"es"}`)
	if xs := c.expect(200, "GET", "/api/state", "")["settings"].(map[string]any)["languages"].([]any); len(xs) != 1 {
		t.Fatal(xs)
	}
	if d := x.expect(200, "GET", "/api/languages/es", ""); d["name"] != "Español" || d["messages"].(map[string]any)["Unknown action."] != "Acción desconocida." {
		t.Fatal(d["name"])
	}
	for _, p := range []string{"xx", "..%2f..%2fes", "es.json", "%00"} {
		x.expect(404, "GET", "/api/languages/"+p, "")
	}
	if d := c.expect(200, "GET", "/api/languages/template", ""); len(d["messages"].(map[string]any)) != len(i18n.IDs) {
		t.Error("the template is not complete")
	}

	if d := c.expect(200, "GET", "/api/languages/en/file", ""); d["version"] != version.Program || d["messages"].(map[string]any)["Unknown action."] != "Unknown action." {
		t.Error("English is not a guide:", d["version"])
	}
	x.expect(404, "GET", "/api/languages/fr/file", "")

	good := file("fr", "Français", `"Unknown action.":"Action inconnue.","{n} row|{n} rows":{"one":"{n} ligne","other":"{n} lignes"},"Not from this version":"x"`)
	d := c.expect(200, "POST", "/api/languages", good)
	if d["translated"] != 2.0 || d["unknown"] != 1.0 {
		t.Error(d)
	}
	for _, bad := range []string{
		file("fr", "Français", `"Unknown action.":"<img src=x onerror=alert(1)>"`),
		file("fr", "Français", `"Unknown action.":"<b>x</b>"`),
		file("fr", "Français", `"{n} row|{n} rows":{"one":"ligne"}`),
		file("en", "English", `"Unknown action.":"x"`),
		file("fr", "<b>x</b>", ``), file("../fr", "x", `"Unknown action.":"x"`), file("fr", "x", ``),
		`{"text":""}`, `{"text":"[]"}`,
	} {
		c.expect(400, "POST", "/api/languages", bad)
	}
	if d := x.expect(200, "GET", "/api/languages/fr", ""); d["messages"].(map[string]any)["Unknown action."] != "Action inconnue." {
		t.Error("a rejected file touched the previous one", d)
	}

	if d := x.expect(200, "GET", "/api/languages/fr/file", ""); len(d["messages"].(map[string]any)) != len(i18n.IDs) || d["version"] != version.Program {
		t.Error("the file to go on translating is not complete")
	}

	// Each person has their own.
	if d := c.expect(200, "POST", "/api/language", `{"code":"fr"}`); d["language"] != "fr" {
		t.Error(d["language"])
	}
	c.expect(400, "POST", "/api/language", `{"code":"xx"}`)
	if _, err := c.s.b.ExecContext(t.Context(), "INSERT INTO user(name, password, created) SELECT 'eva', password, created FROM user"); err != nil {
		t.Fatal(err)
	}
	x.token = x.expect(200, "POST", "/api/login", `{"user":"eva","password":"`+testPassword+`"}`)["token"].(string)
	x.expect(200, "POST", "/api/language", `{"code":"es"}`)
	if a, b := c.expect(200, "GET", "/api/state", "")["language"], x.expect(200, "GET", "/api/state", "")["language"]; a != "fr" || b != "es" {
		t.Error(a, b)
	}

	// One with the code of a built-in language is used instead of it. Removing it takes the language away.
	c.expect(200, "POST", "/api/languages", file("es", "Español (nuestro)", `"Unknown action.":"¿Qué?"`))
	n := 0
	for _, l := range c.languages() {
		if l.Code == "es" {
			n++
			if !l.Custom || l.Translated != 1 {
				t.Error(l)
			}
		}
	}
	if n != 1 {
		t.Error("Spanish is listed", n, "times")
	}
	c.expect(200, "POST", "/api/languages/remove", `{"code":"es"}`)
	c.expect(200, "POST", "/api/languages/remove", `{"code":"fr"}`)
	c.expect(400, "POST", "/api/languages/remove", `{"code":"fr"}`)
	if a, b := c.expect(200, "GET", "/api/state", "")["language"], x.expect(200, "GET", "/api/state", "")["language"]; a != "" || b != "" {
		t.Error("languages after removing:", a, b)
	}
}

func TestLanguageLimit(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	add := func(code, i int) {
		t.Helper()
		c.expect(code, "POST", "/api/languages", file(fmt.Sprintf("q%c%c", 'a'+i/26, 'a'+i%26), "x", `"Unknown action.":"x"`))
	}
	for i := range i18n.MaxCustom {
		add(200, i)
	}
	add(400, i18n.MaxCustom)
	add(200, 0) // replacing one is still possible
	big, _ := json.Marshal(map[string]string{"text": strings.Repeat("x", i18n.MaxFile+1)})
	c.expect(400, "POST", "/api/languages", string(big))
}
