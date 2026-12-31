package match

import (
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/vault"
)

func TestSystemAndOldVulns(t *testing.T) {
	keyring.MockInit()
	dir := t.TempDir()
	b, err := vault.Open(t.Context(), dir, vault.NewKeyring(dir, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	for _, s := range []string{
		"INSERT INTO product(id, part, vendor, name, cves, key) VALUES(1, 'a', 'home', 'prog', 1, 'prog')",
		"INSERT INTO cve SELECT 'CVE-2025-'||column1, 9.8, '3.1', column2, '', '', '', 'Analyzed', '2026-01-01', x'', 'yes', 'total' FROM (VALUES('0001', '2025-10-05'), ('0002', '2025-10-05'), ('0003', '2010-01-01'))",
		"INSERT INTO rule SELECT 1, 'CVE-2025-'||column1, x'00'||cast(replace(column2, ' ', char(31)) AS BLOB) FROM (VALUES('0001', '*      2.0 windows'), ('0002', '*      2.0 macos,windows'), ('0003', '*      '))",
	} {
		if _, err := b.Sources.ExecContext(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	}
	for origin, want := range map[string]string{"": "0001:4 0002:4 0003:4 ", "mac/app/com.home.prog": "0002:4 0003:5 ", "pc/win/prog": "0001:4 0002:4 0003:5 "} {
		hs, err := MatchAll(t.Context(), b, model.All{Inventory: []model.Row{{Product: "a:home:prog", Version: "1.0", Component: "mac",
			Exposure: "internal", Seen: "2026-01-01", Origin: origin}}}, "2026-12-30")
		if err != nil {
			t.Fatal(err)
		}
		by := map[string]int{}
		for _, h := range hs {
			by[h.CVE[9:]] = h.Priority
		}
		s := ""
		for _, k := range []string{"0001", "0002", "0003"} {
			if p := by[k]; p > 0 {
				s += k + ":" + string(rune('0'+p)) + " "
			}
		}
		if s != want {
			t.Errorf("%q: %s", origin, s)
		}
	}
}
