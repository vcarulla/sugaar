package dates

import "testing"

func TestValid(t *testing.T) {
	for s, valid := range map[string]bool{"2026-12-30": true, "2028-02-29": true, "2027-02-29": false, "2026-02-30": false, "2026-13-01": false, "2026-00-10": false,
		"2026-1-5": false, "0000-01-01": false, "0001-01-01": false, "9999-12-31": false, "-2026-01-01": false, "30/12/2026": false, "2026-12-30T10:00": false,
		"２０２６-12-30": false, "": false, "today": false, "2026-12-3i": false} {
		if Valid(s) != valid {
			t.Errorf("%q: %v", s, !valid)
		}
	}
	if x := Plus("2028-02-29", 1, 0, 0); x != "2029-03-01" {
		t.Error(x)
	}
	if O("2030-01-01", "2026-12-31", "?") != "?" || O("2026-01-01", "2026-12-31", "?") != "2026-01-01" || O("x", "", "") != "" {
		t.Error("O")
	}
}
