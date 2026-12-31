package web

import (
	"database/sql"
	"testing"
	"time"

	"github.com/vcarulla/sugaar/internal/match"
)

// The detail is deleted after a month, but the summary stays and the last two days can always be compared.
func TestSnapshotDoesNotGrowForever(t *testing.T) {
	c := startTest(t)
	count := func(q string) (n int) {
		if err := c.s.b.QueryRowContext(t.Context(), q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	snapshot := func(day time.Time, hs ...match.Finding) {
		if err := c.s.b.Tx(t.Context(), func(tx *sql.Tx) error { return saveSnapshot(t.Context(), tx, hs, day.Format(time.DateOnly)) }); err != nil {
			t.Fatal(err)
		}
	}
	one := func(cve string, p int) match.Finding {
		return match.Finding{CVE: cve, Product: "x", Version: "1", Priority: p}
	}
	day := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for n := range 100 {
		snapshot(day.AddDate(0, 0, n), one("CVE-2026-0001", 1), one("CVE-2026-0002", 4))
		snapshot(day.AddDate(0, 0, n), one("CVE-2026-0001", 1), one("CVE-2026-0002", 4)) // twice on the same day does not duplicate
	}
	if d, r := count("SELECT count(DISTINCT day) FROM snapshot"), count("SELECT count(DISTINCT day) FROM day_summary"); d != 31 || r != 100 {
		t.Fatal(d, r)
	}
	snapshot(day.AddDate(1, 0, 0), one("CVE-2026-0002", 4), one("CVE-2026-0003", 5)) // a year without opening it
	if d := count("SELECT count(DISTINCT day) FROM snapshot"); d != 2 {
		t.Fatal(d)
	}
	h, err := history(t.Context(), c.s.b)
	if err != nil || len(h["days"].([]tally)) != 101 || len(h["changes"].([]difference)) != 2 {
		t.Fatal(err, h["changes"])
	}
}
