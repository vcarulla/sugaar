package i18n

import (
	"bytes"
	"encoding/json"
	"html"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/version"
)

var (
	inGo   = regexp.MustCompile(`\bmsg\.[TE]\(\s*("(?:[^"\\\n]|\\.)*")?`)
	inPage = regexp.MustCompile(`(?:^|[^\w.$])(?:t|txt|m)\(\s*("(?:[^"\\\n]|\\.)*")`)
	tags   = regexp.MustCompile(`(<[^>]*\sdata-t[^>]*>)([^<]*)`)
	marks  = map[string]*regexp.Regexp{"data-t": nil, "data-t-label": regexp.MustCompile(`\saria-label="([^"]*)"`), "data-t-title": regexp.MustCompile(`\stitle="([^"]*)"`)}
)

// findTexts finds every text for people in the code, which is why they have to be written as literals.
func findTexts(t *testing.T) []string {
	ids := map[string]bool{}
	add := func(file, literal string) {
		var s string
		if err := json.Unmarshal([]byte(literal), &s); err != nil {
			t.Fatalf("%s: %s: %v", file, literal, err)
		}
		ids[s] = true
	}
	for _, dir := range []string{"../../cmd", "../../internal", "../../addons"} {
		err := filepath.WalkDir(dir, func(f string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(f, "_test.go") || strings.HasSuffix(f, "msg.go") {
				return err
			}
			b, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			switch filepath.Ext(f) {
			case ".go":
				for _, m := range inGo.FindAllSubmatch(b, -1) {
					if len(m[1]) == 0 {
						t.Errorf("%s: a text that is not a literal: %s", f, m[0])
						continue
					}
					add(f, string(m[1]))
				}
			case ".js":
				if filepath.Base(f) == "i18n.js" {
					return nil // the examples of its comments
				}
				for _, m := range inPage.FindAllSubmatch(b, -1) {
					add(f, string(m[1]))
				}
			case ".html":
				for _, m := range tags.FindAllStringSubmatch(string(b), -1) {
					for mark, r := range marks {
						if !regexp.MustCompile(`\s` + mark + `[\s>]`).MatchString(m[1]) {
							continue
						}
						x := m[2]
						if r != nil {
							x = r.FindStringSubmatch(m[1])[1]
						}
						ids[html.UnescapeString(x)] = true
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return slices.Sorted(maps.Keys(ids))
}

// required has to be complete. The others can be behind: the page says so, and shows in English what is missing.
const required = "es"

// en.json is the list of every text. After changing one:
//
//	SUGAAR_UPDATE=1 go test ./internal/i18n
func TestLanguagesAreComplete(t *testing.T) {
	ids := findTexts(t)
	if os.Getenv("SUGAAR_UPDATE") != "" {
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		e.SetIndent("", " ")
		if err := e.Encode(english{Default, "English", version.Program, ids}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("locales/en.json", b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Skip("en.json rewritten: run it again without SUGAAR_UPDATE")
	}
	if !slices.Equal(ids, IDs) {
		for _, x := range ids {
			if !slices.Contains(IDs, x) {
				t.Errorf("not in en.json: %q", x)
			}
		}
		for _, x := range IDs {
			if !slices.Contains(ids, x) {
				t.Errorf("no longer used: %q", x)
			}
		}
	}
	if source.Version != version.Program {
		t.Errorf("en.json is from %s and the program is %s: rewrite it", source.Version, version.Program)
	}
	for code, l := range BuiltIn {
		if code == Default {
			continue
		}
		raw, _ := locales.ReadFile("locales/" + code + ".json")
		if _, unknown, err := Read(raw); err != nil || unknown > 0 {
			t.Error(code, "has texts that are not used:", unknown, err)
		}
		missing := 0
		for _, id := range ids {
			f := l.Messages[id]
			if len(f) == 0 {
				if missing++; code == required {
					t.Errorf("%s: missing %q", code, id)
				}
			} else if strings.Contains(id, "|") && f["one"] == "" {
				t.Errorf("%s: the singular of %q is missing", code, id)
			}
		}
		if missing == 0 && l.Version != version.Program {
			t.Errorf("%s: it is complete and says %q: write %s", code, l.Version, version.Program)
		}
		if missing > 0 {
			t.Logf("%s: %d texts missing, from %s", code, missing, l.Version)
		}
	}
}

func TestRead(t *testing.T) {
	defer func(ids []string) { IDs = ids }(IDs)
	IDs = []string{"Hi {name}", "{n} row|{n} rows", "Press <b>x</b>"}
	file := func(messages string) string {
		return `{"code":"fr","name":"Français","messages":{` + messages + `}}`
	}
	l, unknown, err := Read([]byte("\ufeff" + file(`"Hi {name}":"Salut {name}","{n} row|{n} rows":{"one":"une ligne","other":"{n} lignes"},"Press <b>x</b>":"","From another version":"x"`)))
	if err != nil || unknown != 1 || len(l.Messages) != 2 {
		t.Fatal(l, unknown, err)
	}
	for _, x := range []struct{ file, want string }{
		{file(`"Hi {name}":"Salut"`), "{name} is missing"},
		{file(`"Hi {name}":"{name} {name}"`), "twice"},
		{file(`"Hi {name}":"Salut {nom} {name}"`), "{nom} is not in the original"},
		{file(`"Hi {name}":{"one":"Salut {name}","other":"Salut {name}"}`), "does not change"},
		{file(`"{n} row|{n} rows":{"one":"une ligne"}`), "other is missing"},
		{file(`"{n} row|{n} rows":{"plural":"{n}","other":"{n}"}`), "does not exist"},
		{file(`"Press <b>x</b>":"Appuyez <b>x</b><script>alert(1)</script>"`), "formatting"},
		{file(`"Press <b>x</b>":"<b onclick=x>x</b>"`), "formatting"},
		{file(`"Hi {name}":"<img src=x> {name}"`), "formatting"},
		{file(`"Hi {name}":"Salut {name} <img src=x onerror=alert(1) "`), "formatting"},
		{file(`"Press <b>x</b>":"<b>x</b> <<b>x</b>script"`), "formatting"},
		{file(`"Hi {name}":"Salut\u0000 {name}"`), "control"},
		{file(`"Hi {name}":"` + strings.Repeat("a", 5000) + `{name}"`), "too long"},
		{file(`"Hi {name}":7`), "not a language file"},
		{`{"code":"../x","name":"x","messages":{}}`, "code"},
		{`{"code":"FR","name":"x","messages":{}}`, "code"},
		{`{"code":"fr","name":" ","messages":{}}`, "name"},
		{`{"code":"fr","name":"` + strings.Repeat("x", 61) + `","messages":{}}`, "name"},
		{`{"code":"fr","name":"x","version":"<b>","messages":{}}`, "version"},
		{`{"code":"fr","name":"x","version":1,"messages":{}}`, "not a language file"},
		{`[]`, "not a language file"}, {``, "not a language file"}, {"\xff\xfe", "UTF-8"},
		{strings.Repeat(" ", MaxFile+1), "too large"},
	} {
		if _, _, err := Read([]byte(x.file)); err == nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%.80s: %v", x.file, err)
		}
	}
	// The file to go on translating keeps what there is, says its version and can be sent back.
	l.Version = "0.1.0"
	whole := Complete(l)
	if whole.Version != source.Version || len(whole.Messages) != 3 || whole.Messages["Hi {name}"]["other"] != "Salut {name}" || whole.Messages["Press <b>x</b>"]["other"] != "" {
		t.Error(whole)
	}
	back, _ := json.Marshal(whole)
	if again, _, err := Read(back); err != nil || len(again.Messages) != 2 || again.Version != source.Version {
		t.Error(again, err)
	}
	if en := Complete(Language{Code: Default}); en.Messages["{n} row|{n} rows"]["one"] != "{n} row" || en.Messages["{n} row|{n} rows"]["other"] != "{n} rows" {
		t.Error(en)
	}
	// A template sent back as it came is valid, with nothing translated.
	tpl := Template()
	tpl.Name = "Test"
	b, _ := json.Marshal(tpl)
	if l, _, err := Read(b); err != nil || len(l.Messages) != 0 {
		t.Error(l.Messages, err)
	}
}

func TestIn(t *testing.T) {
	if len(BuiltIn["es"].Messages) == 0 {
		t.Fatal("Spanish is missing")
	}
	for code, want := range map[string]string{"es": "3 filas", "es-AR": "3 filas", "fr": "3 rows", "": "3 rows"} {
		if s := msg.T("{n} row|{n} rows", "n", 3).In(In(code)); s != want {
			t.Error(code, s)
		}
	}
}
