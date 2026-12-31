package web

import (
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The page and the answers carry the same mark, also without a session: that is when it is compared.
func TestPageMark(t *testing.T) {
	c := startTest(t)
	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = c.s.hosts[0]
		w := httptest.NewRecorder()
		c.s.handler().ServeHTTP(w, r)
		return w
	}
	mark := get("/api/state").Header().Get("X-Sugaar-Page")
	if len(mark) != 16 {
		t.Fatal(mark)
	}
	if body := get("/").Body.String(); !strings.Contains(body, `<meta name="page" content="`+mark+`">`) {
		t.Fatal(body)
	}
}

// A typing mistake in the page leaves it blank, and nothing else here would notice.
func TestPageIsWellWritten(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is needed to check the page")
	}
	files, _ := filepath.Glob("static/*.js")
	if len(files) < 10 {
		t.Fatal(files)
	}
	for _, f := range files {
		if out, err := exec.CommandContext(t.Context(), node, "--check", f).CombinedOutput(); err != nil {
			t.Errorf("%s: %s", f, out)
		}
	}
}

// Each script is loaded, each file is served as what it is, and no name is declared in two of them:
// they share it, and the second one would not load.
func TestPageFiles(t *testing.T) {
	c := startTest(t)
	index, declared := string(pageFiles()["index.html"]), map[string]string{}
	for name, body := range pageFiles() {
		if name == "index.html" {
			continue
		}
		r := httptest.NewRequest("GET", "/"+name, nil)
		r.Host = c.s.hosts[0]
		w := httptest.NewRecorder()
		c.s.handler().ServeHTTP(w, r)
		if kind := kinds[filepath.Ext(name)]; w.Code != 200 || kind == "" || w.Header().Get("Content-Type") != kind || w.Body.Len() != len(body) {
			t.Error(name, w.Code, w.Header())
		}
		if filepath.Ext(name) != ".js" {
			continue
		}
		if !strings.Contains(index, `<script src="/`+name+`"></script>`) {
			t.Error("not loaded:", name)
		}
		for _, m := range regexp.MustCompile(`(?m)^(?:const|let|async function|function) (\w+)`).FindAllStringSubmatch(string(body), -1) {
			if other, has := declared[m[1]]; has {
				t.Errorf("%s is in %s and in %s", m[1], other, name)
			}
			declared[m[1]] = name
		}
	}
}
