package match

import (
	"slices"
	"testing"
)

func vuln(exposed, kev, automatic, control bool, epss float64) Finding {
	h := Finding{Exposure: "internal", Automatic: automatic, Control: control, AttackFrom: "CISA", EPSS: epss}
	if exposed {
		h.Exposure = "internet"
	}
	if kev {
		h.KEV = "2026-01-01"
	}
	return h
}

// The 16 rows of the table in directive BOD 26-04, in order: days (0 is "when the system is
// updated") and whether it asks to look for traces of an intrusion.
func TestAgainstCISATable(t *testing.T) {
	cisa := []struct {
		days   int
		review bool
	}{{3, true}, {3, false}, {3, true}, {14, false}, {3, false}, {14, false}, {14, false}, {60, false},
		{3, true}, {14, false}, {14, false}, {14, false}, {60, false}, {60, false}, {0, false}, {0, false}}
	days := map[int]int{1: 3, 2: 14, 3: 30, 4: 60, 5: 0}
	var different []int
	for i, c := range cisa {
		h := vuln(i < 8, i%8 < 4, i%4 < 2, i%2 == 0, 0)
		h.prioritize("medium")
		if h.Review != c.review {
			t.Errorf("row %d: review %v", i+1, h.Review)
		}
		if days[h.Priority] != c.days {
			different = append(different, i+1)
		}
	}
	// Only without confirmed exploitation, and with a low EPSS. docs/PRIORITIES.md says why.
	if !slices.Equal(different, []int{5, 6, 7, 8}) {
		t.Error("rows that differ from CISA:", different)
	}
}

// Making a single fact worse can never lower the urgency. It goes through every combination: the paper
// (docs/paper) states it as a property.
func TestMonotonicity(t *testing.T) {
	bands := []float64{0, EPSSMedium, EPSSHigh}
	level := func(x [5]int) int {
		return vuln(x[0] == 1, x[1] == 1, x[2] == 1, x[3] == 1, bands[x[4]]).level()
	}
	n := 0
	for i := range 48 {
		x := [5]int{i & 1, i >> 1 & 1, i >> 2 & 1, i >> 3 & 1, i >> 4}
		for k, cap := range [5]int{1, 1, 1, 1, 2} {
			if worse := x; x[k] < cap {
				worse[k]++
				n++
				if level(worse) > level(x) {
					t.Errorf("%v is P%d and %v is P%d", x, level(x), worse, level(worse))
				}
			}
		}
	}
	if n != 128 {
		t.Error("comparisons:", n)
	}
}

func TestImportance(t *testing.T) {
	for _, x := range []struct {
		h          Finding
		importance string
		want       int
	}{
		{vuln(true, false, true, true, 0), "medium", 2}, {vuln(true, false, true, true, 0), "high", 1}, {vuln(true, false, true, true, 0), "low", 3},
		{vuln(false, true, false, false, 0), "low", 2}, // what is already exploited does not go down
		{vuln(false, false, false, false, 0), "high", 5},
		{Finding{Exposure: "unknown", KEV: "x", Control: true}, "medium", 1},
		{Finding{Exposure: "internal", Exploitation: "active"}, "medium", 2},
	} {
		if x.h.prioritize(x.importance); x.h.Priority != x.want {
			t.Errorf("P%d, want P%d: %+v", x.h.Priority, x.want, x.h)
		}
	}
}

func TestAttack(t *testing.T) {
	for _, x := range []struct {
		auto, impact, vector string
		a, c                 bool
		per                  string
	}{
		{"no", "partial", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", false, false, "CISA"},
		{"yes", "total", "", true, true, "CISA"},
		{"", "", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", true, true, "CVSS"},
		{"", "", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", false, true, "CVSS"},
		{"", "", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:H/A:H", true, false, "CVSS"},
		{"", "", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", true, true, "CVSS"},
		{"", "", "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:H/SC:H/SI:H/SA:H", false, false, "CVSS"},
		{"", "", "AV:N/AC:L/Au:N/C:C/I:C/A:C", true, true, "CVSS"},
		{"", "", "", false, true, ""},
	} {
		if a, c, s := attack(x.auto, x.impact, x.vector); a != x.a || c != x.c || s != x.per {
			t.Error(x, a, c, s)
		}
	}
}
