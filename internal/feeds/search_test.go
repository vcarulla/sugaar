package feeds

import (
	"testing"

	"github.com/vcarulla/sugaar/internal/version"
)

func TestSearch(t *testing.T) {
	b := openBase(t)
	for _, x := range [][]any{
		{"a", "apache", "http_server", "httpserver", 700}, {"f", "apache software foundation", "http server", "httpserver", 9},
		{"f", "another company", "http server", "httpserver", 2}, {"a", "traefik", "traefik", "traefik", 90},
		{"a", "google", "chrome", "chrome", 8000}, {"o", "google", "chrome", "chrome", 2}, {"a", "nodejs", "node.js", "nodejs", 200}, {"a", "joyent", "node.js", "nodejs", 2},
		{"o", "fortinet", "fortios", "fortios", 300}, {"h", "fortinet", "fortigate", "fortigate", 1},
	} {
		if _, err := b.Sources.ExecContext(t.Context(), "INSERT INTO product(part, vendor, name, key, cves) VALUES(?,?,?,?,?)", x...); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.Sources.ExecContext(t.Context(), "INSERT INTO known VALUES('fortios', 'FortiOS', 'cpe', 'o:fortinet:fortios')"); err != nil {
		t.Fatal(err)
	}
	first := func(q string) string {
		xs, err := Search(t.Context(), b.DB, q)
		if err != nil {
			t.Fatal(err)
		}
		if len(xs) == 0 {
			return ""
		}
		return xs[0].Product + "|" + xs[0].Name
	}
	for q, wanted := range map[string]string{
		"apache http": "a:apache:http_server|Http Server", "HTTP_Server": "a:apache:http_server|Http Server",
		"forti": "o:fortinet:fortios|FortiOS", "traef": "traefik|traefik", "node.js": "node|node", "chrome": "a:google:chrome|Chrome", "x": "", "nothing like it": "", "%": "", "'": "",
	} {
		if v := first(q); v != wanted {
			t.Errorf("%q: %s", q, v)
		}
	}
	if xs, _ := Search(t.Context(), b.DB, "chrome"); len(xs) != 1 {
		t.Errorf("the same product twice: %+v", xs)
	}
	ids, err := Declareds(t.Context(), b.DB, "apache:http_server")
	if err != nil || len(ids) != 1 {
		t.Errorf("it had to add only what is from the same vendor: %v %v", ids, err)
	}
	for p, wanted := range map[string]string{"unlisted:Forti OS": "o:fortinet:fortios", "unlisted:Traefik": "traefik", "unlisted:My Program": "", "unlisted:??": ""} {
		if v, err := Linkable(t.Context(), b.DB, p); v != wanted || err != nil {
			t.Errorf("%s: %q %v", p, v, err)
		}
	}
}

// A text with separators must not damage the row.
func TestForeignSeparators(t *testing.T) {
	c := newCompressor()
	rs, err := Ranges(c.ranges([]version.Rule{{Version: "1\x1f2\x1e3", ToExc: "4"}}), "CVE-2026-0001", "x")
	if err != nil || len(rs) != 1 || rs[0].Version != "123" || rs[0].ToExc != "4" {
		t.Errorf("%+v %v", rs, err)
	}
	d, refs, err := Detail(c.detail("a\x00b\nc", "[]"))
	if err != nil || d != "ab\nc" || refs != "[]" {
		t.Errorf("%q %q %v", d, refs, err)
	}
}
