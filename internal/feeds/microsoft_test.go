package feeds

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

func openBase(t *testing.T) *vault.Vault {
	keyring.MockInit()
	dir := t.TempDir()
	b, err := vault.Open(t.Context(), dir, vault.NewKeyring(dir, ""))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}

func TestMicrosoft(t *testing.T) {
	b := openBase(t)
	raw := `{"ProductTree":{"FullProductName":[{"ProductID":"1","Value":"Windows 11 Version 24H2 for x64-based Systems"},
	{"ProductID":"2","Value":"Windows Server 2025"},{"ProductID":"3","Value":"Microsoft Excel"}]},"Vulnerability":[
	{"CVE":"CVE-2026-1","Title":{"Value":"Flaw"},"Notes":[{"Type":2,"Value":"<p>With &amp; detail</p>"}],
	 "CVSSScoreSets":[{"BaseScore":7.8,"Vector":"CVSS:3.1/AV:L","ProductID":["1"]},{"BaseScore":9.9,"Vector":"x","ProductID":["3"]}],
	 "Remediations":[{"FixedBuild":"10.0.26100.100","SubType":"Security Update","ProductID":["1"]},
	  {"FixedBuild":"10.0.26100.90","SubType":"Security Hotpatch Update","ProductID":["1"]},
	  {"FixedBuild":"10.0.26100.500","SubType":"Security Update","ProductID":["2"]},
	  {"FixedBuild":"10.0.26100.999","SubType":"Servicing Stack Update","ProductID":["2"]},
	  {"FixedBuild":"16.0.1","SubType":"Security Update","ProductID":["3"]}]},
	{"CVE":"CVE-2026-2","Remediations":[{"FixedBuild":"16.0.1","SubType":"Security Update","ProductID":["3"]}]}]}`
	for range 2 { // repeating does not duplicate
		if _, err := LoadMicrosoft(t.Context(), b, "2026-Dec", "1", []byte(raw)); err != nil {
			t.Fatal(err)
		}
	}
	var s string
	err := b.QueryRow("SELECT group_concat(distro||' '||source||' '||fixed, char(10) ORDER BY distro, source) FROM pkg_rule").Scan(&s)
	if want := "windows-server:10.0.26100 windows-server 10.0.26100.500\nwindows-server:10.0.26100 windows-server-hotpatch 10.0.26100.500\n" +
		"windows:10.0.26100 windows 10.0.26100.100\nwindows:10.0.26100 windows-hotpatch 10.0.26100.90"; err != nil || s != want {
		t.Fatal(err, s)
	}
	var packed []byte
	err = b.QueryRow("SELECT cvss||' '||cvss_ver||' ', detail FROM cve").Scan(&s, &packed)
	desc, _, _ := Detail(packed)
	s += desc
	if err != nil || s != "7.8 3.1 Flaw. With & detail" {
		t.Error(err, s)
	}
}

// With SUGAAR_MSRC=<file of a month> it tests the real format.
func TestMicrosoftReal(t *testing.T) {
	raw, err := os.ReadFile(os.Getenv("SUGAAR_MSRC"))
	if err != nil {
		t.Skip("no file")
	}
	b, start := openBase(t), time.Now()
	n, err := LoadMicrosoft(t.Context(), b, "2026-Dec", "1", raw)
	t.Log(n, err, time.Since(start))
	fs, err := vault.Read(t.Context(), b, "SELECT distro, source, count(*), min(fixed), max(fixed) FROM pkg_rule GROUP BY 1, 2", func(r *sql.Rows, x *string) error {
		var a, f, i, j string
		var c int
		err := r.Scan(&a, &f, &c, &i, &j)
		*x = fmt.Sprint(a, " ", f, " ", c, " ", i, " ", j)
		return err
	})
	for _, f := range fs {
		t.Log(f)
	}
	if err != nil {
		t.Error(err)
	}
}

// Month by month: the ones Microsoft did not touch are not downloaded again, and one that fails does not lose the others.
func TestMicrosoftMonths(t *testing.T) {
	b := openBase(t)
	asked, broken, changed := []string{}, "", ""
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, id, month := strings.Cut(r.URL.Path, "/cvrf/")
		if !month {
			var xs []string
			for n := range 14 {
				id := time.Date(2025, time.Month(1+n), 1, 0, 0, 0, 0, time.UTC)
				revision := "1"
				if id.Format("2006-Jan") == changed {
					revision = "2"
				}
				xs = append(xs, fmt.Sprintf(`{"ID":%q,"InitialReleaseDate":%q,"CurrentReleaseDate":%q}`, id.Format("2006-Jan"), id.Format(time.DateOnly), revision))
			}
			fmt.Fprintf(w, `{"value":[{"ID":"../x"},%s]}`, strings.Join(xs, ","))
			return
		}
		asked = append(asked, id)
		if id == broken {
			fmt.Fprint(w, `{"broken`)
			return
		}
		fmt.Fprintf(w, `{"ProductTree":{"FullProductName":[{"ProductID":"1","Value":"Windows 11 Version 24H2"}]},"Vulnerability":[{"CVE":"CVE-2026-%d",
			"Remediations":[{"FixedBuild":"10.0.26100.100","SubType":"Security Update","ProductID":["1"]}]}]}`, 1000+len(asked))
	}))
	defer s.Close()
	previous := client
	client = s.Client()
	defer func() { client = previous }()
	c := &control{settings: map[string]Setting{"microsoft": {Address: s.URL + "/"}}}
	run := func() error {
		asked = nil
		c.start("microsoft", "pkg:windows")
		_, err := microsoftTask(b).do(context.WithValue(t.Context(), controlKey{}, c), func(msg.M) {})
		return err
	}
	broken = "2025-Dec"
	if err := run(); err == nil || len(asked) != 3 {
		t.Fatal(err, asked)
	}
	broken = ""
	if err := run(); err != nil || len(asked) != 10 || asked[0] != "2025-Dec" || asked[9] != "2025-Mar" {
		t.Fatal(err, asked)
	}
	if err := run(); err != nil || len(asked) != 0 {
		t.Fatal(err, asked)
	}
	changed = "2025-Nov"
	if err := run(); err != nil || !slices.Equal(asked, []string{"2025-Nov"}) {
		t.Fatal(err, asked)
	}
}
