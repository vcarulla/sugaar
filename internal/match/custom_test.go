package match

import (
	"database/sql"
	"slices"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/vault"
)

func TestCustomSources(t *testing.T) {
	keyring.MockInit()
	dir := t.TempDir()
	b, err := vault.Open(t.Context(), dir, vault.NewKeyring(dir, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	row := func(p, v, exp string) model.Row {
		return model.Row{Product: p, Version: v, Component: "h1", Environment: "HOME", Exposure: exp, Seen: "2026-01-01"}
	}
	x := model.All{Inventory: []model.Row{row("unlisted:My Program", "1.5", "internet"), row("a:apache:http_server", "2.4.49", "internal")}}
	load := func(name, text string) {
		t.Helper()
		p := feeds.Custom{Name: name, Format: "csv"}
		xs, err := feeds.PrepareCustom(t.Context(), &p, []byte(text))
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Tx(t.Context(), func(tx *sql.Tx) error { return feeds.SaveCustom(t.Context(), tx, &p, xs) }); err != nil {
			t.Fatal(err)
		}
	}
	by := func() map[string]Finding {
		t.Helper()
		hs, err := MatchAll(t.Context(), b, x, "2026-12-30")
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]Finding{}
		for _, h := range hs {
			m[h.CVE+" "+h.Product] = h
		}
		return m
	}
	// An official vulnerability with CVSS 9.8 whose attack can be automated.
	for _, s := range []string{
		"INSERT INTO product(id, part, vendor, name, cves, key) VALUES(1, 'a', 'apache', 'http_server', 1, 'httpserver')",
		"INSERT INTO cve VALUES('CVE-2021-41773', 9.8, '3.1', '2021-10-05', '', '', '', 'Analyzed', '2026-01-01', x'', 'yes', 'partial')",
		"INSERT INTO rule VALUES(1, 'CVE-2021-41773', x'00' || cast('2.4.49' || char(31,31,31,31,31,31) AS BLOB))",
	} {
		if _, err := b.Sources.ExecContext(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	}
	before := by()
	official := before["CVE-2021-41773 a:apache:http_server"]
	if len(before) != 1 || official.Priority != 4 || !slices.Equal(official.Sources, []string{"NVD"}) {
		t.Fatalf("%+v", before)
	}
	// Nothing a custom source says lowers or hides what is official.
	load("Optimist", "cve,product,versions,exploited,cvss\nCVE-2021-41773,Apache Http Server,< 1.0,no,1\nCVE-2021-41773,,,no,0.1\n")
	h := by()["CVE-2021-41773 a:apache:http_server"]
	if h.Priority != 4 || *h.CVSS != 9.8 || h.Fixed != official.Fixed || h.Certainty != official.Certainty {
		t.Errorf("%+v", h)
	}
	load("Supplier", "cve,product,versions,exploited,cvss\nCVE-2026-9999,my program,>= 1 < 2,no,9.5\nCVE-2026-9998,My Program,< 1,yes,\nCVE-2021-41773,,,yes,\n")
	m := by()
	if len(m) != 2 {
		t.Errorf("%+v", m)
	}
	n := m["CVE-2026-9999 unlisted:My Program"]
	if n.Priority != 4 || n.Fixed != "2" || !slices.Equal(n.Sources, []string{"Supplier"}) || *n.CVSS != 9.5 {
		t.Errorf("%+v", n)
	}
	h = m["CVE-2021-41773 a:apache:http_server"]
	if h.Priority != 2 || h.KEV != "" || !strings.Contains(h.Reason.String(), "reported by Supplier") || !slices.Contains(h.Sources, "NVD") {
		t.Errorf("%+v", h)
	}
	if c, err := CustomCount(t.Context(), b, []string{"unlisted:My Program", "a:apache:http_server"}); err != nil || c["Supplier"] != 1 || c["Optimist"] != 1 {
		t.Error(c, err)
	}
}
