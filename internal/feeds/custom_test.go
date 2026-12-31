package feeds

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vcarulla/sugaar/internal/version"
)

func TestReadVersions(t *testing.T) {
	for _, c := range []struct{ text, yes, no string }{
		{"2.4.49", "2.4.49", "2.4.50"}, {"< 2.4.50", "2.4.49", "2.4.50"}, {"<=2.4.50", "2.4.50", "2.4.51"},
		{">= 2.4.0, < 2.4.50", "2.4.0", "2.3.9"}, {"< 2 | >= 3 < 3.5", "3.4", "2.5"}, {"1.0|2.0", "2.0", "3.0"},
		{"vers:generic/>=1|<2|>=3|<4", "3.5", "2.5"}, {"vers:generic/<=2.5.1", "2.5.1", "2.5.2"}, {"*", "9", ""}, {"< v3.1", "3.0", "3.1"},
	} {
		rs, err := ReadVersions(c.text)
		if err != nil {
			t.Errorf("%s: %v", c.text, err)
			continue
		}
		affects := func(v string) bool {
			for _, r := range rs {
				if version.Affects(v, r, false) != version.No {
					return true
				}
			}
			return false
		}
		if !affects(c.yes) || c.no != "" && affects(c.no) {
			t.Errorf("%s: %+v", c.text, rs)
		}
	}
	for _, x := range []string{"all", "<", "1.0 2.0", "< 1 < 2", "1.0 or earlier", "|", "vers:generic", "2.0 (build 5)", "<script>"} {
		if rs, err := ReadVersions(x); err == nil {
			t.Errorf("accepted %q: %+v", x, rs)
		}
	}
}

func TestReadSheet(t *testing.T) {
	xs, err := ReadSheet([]byte("\ufeffCVE;Product;Version;Exploited;CVSS;Note\r\ncve-2026-0001;My Program;< 2;Yes;7,5;one\x07note\r\n;;;;;\r\nCVE-2026-0002;;;x;;\r\n"))
	if err != nil || len(xs) != 2 || xs[0].CVE != "CVE-2026-0001" || !xs[0].Exploited || xs[0].CVSS != 7.5 || xs[0].Note != "one note" || xs[1].Product != "" {
		t.Fatalf("%+v %v", xs, err)
	}
	for _, x := range []string{"", "product\nx", "cve\n", "cve\nCVE-2026-0001", "cve,exploited\nhello,yes", "cve,exploited\nCVE-2026-0001,maybe",
		"cve,cvss\nCVE-2026-0001,11", "cve,cvss\nCVE-2026-0001,NaN", "cve,versions,exploited\nCVE-2026-0001,1,yes", "cve,product,versions\nCVE-2026-0001,x,all",
		"cve,exploited\nCVE-2026-0001,yes\nCVE-2026-0002,maybe"} {
		if xs, err := ReadSheet([]byte(x)); err == nil {
			t.Errorf("accepted %q: %+v", x, xs)
		}
	}
}

func TestReadMalformedSheet(t *testing.T) {
	for text, says := range map[string]string{
		"cve,product,note\nCVE-2026-0001,x,one, with a comma":                   "more columns",
		"cve,cve\nCVE-2026-0001,x":                                              "repeated",
		"cve,note\nCVE-2026-0001,\"not closed\n":                                "quotes",
		"\x00\x01PK\x03\x04":                                                    "column «cve» is missing",
		`[{"cve":"CVE-2026-0001","product":"x"},{"cve":"hello","product":"x"}]`: "item 2",
		`[{"cve":"CVE-2026-0001","product":["x"]}]`:                             "has to be text",
		`[{"cve":"CVE-2026-0001"`:                                               "malformed",
		`["CVE-2026-0001"]`:                                                     "malformed",
		`[{"cve":"CVE-2026-0001","product":"x"}] extra`:                         "after the list",
		`[]`: "has no rows",
	} {
		if xs, err := ReadSheet([]byte(text)); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%q: %v %v", text, xs, err)
		}
	}
	for _, x := range []string{"cve" + strings.Repeat(",x", 1_000_000), "[" + strings.Repeat("{},", maxNotices) + "{}]"} {
		if _, err := ReadSheet([]byte(x)); err == nil || !strings.Contains(err.Error(), "Too many") {
			t.Error(err)
		}
	}
	a, err1 := ReadSheet([]byte("cve,product,version,exploited,cvss,note\nCVE-2026-0001,My Program,< 2,yes,7.5,hello\n"))
	b, err2 := ReadSheet([]byte(` [{"CVE":"cve-2026-0001","product":"My Program","version":"< 2","exploited":true,"cvss":7.5,"note":"hello","other":{}}]`))
	if err1 != nil || err2 != nil || !reflect.DeepEqual(a, b) {
		t.Fatal(a, b, err1, err2)
	}
}

const noticeCSAF = `{"document":{"csaf_version":"2.0","title":"Notice"},"product_tree":{"branches":[{"category":"vendor","name":"Home","branches":[
 {"category":"product_name","name":"Router X","branches":[
  {"category":"product_version_range","name":"vers:generic/<4.2","product":{"product_id":"1","name":"Router X <4.2"}},
  {"category":"product_version","name":"5.0","product":{"product_id":"2","name":"Router X 5.0","product_identification_helper":{"cpe":"cpe:2.3:o:home:router_x:5.0:*:*:*:*:*:*:*"}}},
  {"category":"product_version_range","name":"earlier than May","product":{"product_id":"3","name":"odd"}}]}]}]},
 "vulnerabilities":[{"cve":"CVE-2026-0001","notes":[{"category":"description","text":"A flaw"}],"product_status":{"known_affected":["1","2","3","9"],"fixed":["1"]},
 "scores":[{"cvss_v3":{"baseScore":8.1}}]},{"title":"no cve","product_status":{"known_affected":["1"]}}]}`

func TestReadCSAF(t *testing.T) {
	xs, skipped, err := ReadCSAF([]byte(noticeCSAF))
	if err != nil || skipped != 3 {
		t.Fatalf("%+v %d %v", xs, skipped, err)
	}
	names := []string{}
	for _, x := range xs {
		names = append(names, x.Product)
		if x.CVSS != 8.1 || x.Note != "A flaw" || x.Exploited {
			t.Errorf("%+v", x)
		}
	}
	if s := strings.Join(names, "|"); s != "Router X|Home Router X|o:home:router_x|Router X|Home Router X" {
		t.Error(s)
	}
	for _, x := range []string{"", "{}", "[]", `{"document":{"csaf_version":"2.0"}}`} {
		if _, _, err := ReadCSAF([]byte(x)); err == nil {
			t.Errorf("accepted %q", x)
		}
	}
}

// With real notices: SUGAAR_CSAF=<folder>.
func TestCSAFReal(t *testing.T) {
	d := os.Getenv("SUGAAR_CSAF")
	if d == "" {
		t.Skip()
	}
	paths, _ := filepath.Glob(filepath.Join(d, "*.json"))
	for _, r := range paths {
		raw, err := os.ReadFile(r)
		if err != nil {
			t.Fatal(err)
		}
		xs, skipped, err := ReadCSAF(raw)
		t.Log(filepath.Base(r), len(xs), "notices,", skipped, "skipped", err)
		for _, x := range xs[:min(len(xs), 3)] {
			t.Logf("   %s %q %+v %v", x.CVE, x.Product, x.Rules, x.CVSS)
		}
	}
}

// A small file must not be able to ask for a huge amount of work.
func TestCSAFMultiplying(t *testing.T) {
	do := func(version string, vulns int) error {
		_, _, err := readCustom("csaf", []byte(`{"document":{"csaf_version":"2.0","title":"x"},"product_tree":{"branches":[{"category":"product_name","name":"P","branches":[{"category":"product_version_range","name":"`+
			version+`","product":{"product_id":"1","name":"n"}}]}]},"vulnerabilities":[`+
			strings.TrimSuffix(strings.Repeat(`{"cve":"CVE-2026-0001","product_status":{"known_affected":["1"]}},`, vulns), ",")+`]}`))
		return err
	}
	before := time.Now()
	if err := do("vers:generic/"+strings.Repeat("<1|", 50_000)+"<1", 20_000); err == nil {
		t.Error("accepted a giant range")
	}
	if err := do("vers:generic/"+strings.Repeat("<1|", 500)+"<1", 20_000); err == nil || !strings.Contains(err.Error(), "too many version ranges") {
		t.Error(err)
	}
	if err := do("vers:generic/<"+strings.Repeat("1", 1900), 40_000); err == nil || !strings.Contains(err.Error(), "too much text") {
		t.Error(err)
	}
	if err := do("vers:generic/<4.2", 100); err != nil {
		t.Error(err)
	}
	if d := time.Since(before); d > 10*time.Second {
		t.Error("it took", d)
	}
	if x := trim("a\u202eb\u2066c"); x != "abc" {
		t.Errorf("%q", x)
	}
}

// Different ways for a 3 MB file, the most the page accepts, to ask for much more than its size.
func TestCSAFRepeating(t *testing.T) {
	build := func(name, kind, version, cve string, products, vulns int) string {
		var ps, ids strings.Builder
		for i := range products {
			fmt.Fprintf(&ps, `,{"category":"x","product":{"product_id":"%d"}}`, i)
			fmt.Fprintf(&ids, `,"%d"`, i)
		}
		return `{"document":{"csaf_version":"2.0"},"product_tree":{"branches":[{"category":"vendor","name":"` + name + `","branches":[{"category":"product_name","name":"` + name +
			`","branches":[{"category":"` + kind + `","name":"` + version + `","branches":[` + strings.TrimPrefix(ps.String(), ",") + `]}]}]}]},"vulnerabilities":[` +
			strings.TrimSuffix(strings.Repeat(`{"cve":"`+cve+`","product_status":{"known_affected":[`+strings.TrimPrefix(ids.String(), ",")+`]}},`, vulns), ",") + `]}`
	}
	length, span := strings.Repeat("a", 1<<20), "vers:generic/"+strings.Repeat("<1|", 600)+"<1"
	for name, text := range map[string]string{
		"giant name":     build(length, "product_version", "1", "CVE-2026-0001", 20_000, 1),
		"giant version":  build("P", "product_version", length, "CVE-2026-0001", 40_000, 1),
		"giant range":    build("P", "product_version_range", length, "CVE-2026-0001", 40_000, 1),
		"repeated range": build("P", "product_version_range", span, "CVE-2026-0001", 40_000, 1),
		"giant CVE":      build("P", "product_version", "1", "CVE-2026-"+strings.Repeat("1", 1<<20), 40_000, 1),
		"all by all":     build("P", "product_version", "1", "CVE-2026-0001", 2_000, 200),
		"many products":  build("P", "product_version", "1", "CVE-2026-0001", maxNotices+1, 1),
	} {
		before := time.Now()
		if xs, _, err := ReadCSAF([]byte(text)); err == nil {
			t.Errorf("%s: accepted %d notices", name, len(xs))
		}
		t.Log(name, len(text)>>10, "KB", time.Since(before).Round(time.Millisecond))
		if d := time.Since(before); d > 5*time.Second {
			t.Errorf("%s: it took %v", name, d)
		}
	}
}

// Repeating the identifier does not dodge the count.
func TestCSAFSameProduct(t *testing.T) {
	build := func(branch func(i int) string) error {
		var b strings.Builder
		for i := range 30_000 {
			b.WriteString("," + branch(i))
		}
		_, _, err := ReadCSAF([]byte(`{"document":{"csaf_version":"2.0"},"product_tree":{"branches":[{"category":"vendor","name":"` + strings.Repeat("ñ", 1900) +
			`","branches":[` + b.String()[1:] + `]}]},"vulnerabilities":[{"cve":"CVE-2026-0001","product_status":{"known_affected":["1"]}}]}`))
		return err
	}
	if err := build(func(i int) string {
		return fmt.Sprintf(`{"category":"product_name","name":"p%d","product":{"product_id":"1"}}`, i)
	}); err == nil || !strings.Contains(err.Error(), "too much text") {
		t.Error(err)
	}
	if err := build(func(i int) string {
		return fmt.Sprintf(`{"category":"product_version_range","name":"vers:x/%s<%d","product":{"product_id":"1"}}`, strings.Repeat("<1|", 15), i)
	}); err == nil || !strings.Contains(err.Error(), "too many version ranges") {
		t.Error(err)
	}
}

func TestImpossibleScores(t *testing.T) {
	read := func(v string) error {
		_, err := ReadSheet([]byte("cve;cvss\nCVE-2026-0001;" + v + "\n"))
		return err
	}
	for _, v := range []string{"0.1", "10", "7,5", "9.8", "10.0"} {
		if err := read(v); err != nil {
			t.Error(v, err)
		}
	}
	for _, v := range []string{"-1", "-0", "+5", "10.1", "11", "NaN", "Inf", "-Inf", "1e1", "0x1p3", "3i", "2+3i", "√2", "1/2", "7.5.1", "７", "1 0", "99999999999999999999", "5%"} {
		if read(v) == nil {
			t.Error("accepted", v)
		}
	}
}
