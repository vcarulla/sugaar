package version

import "testing"

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		r    int
	}{
		{"1.2", "1.2.0", 0}, {"v1.10", "1.9", 1}, {"2.0-rc1", "2.0", -1}, {"2.0-rc2", "2.0-rc10", -1},
		{"1.0-beta", "1.0-beta1", -1}, {"99999999999999999999999", "2", 1}, {"", "0", 0},
	} {
		if r := Compare(c.a, c.b, false); r != c.r {
			t.Errorf("%s and %s: %d", c.a, c.b, r)
		}
	}
	if Compare("8u312", "1.8.0_312", true) != 0 || Compare("8u40", "8u312", true) != -1 {
		t.Error("java")
	}
}

func TestUnorderedLimit(t *testing.T) {
	for limit, c := range map[string]Certainty{"2025-01-13": Probable, "16d1c045924fc6d42bdca45bc6db22d5ba3ab8f8": Probable, "9.2": Confirmed, "9.0": No} {
		if x := Affects("9.1", Rule{Version: "*", ToExc: limit}, false); x != c {
			t.Error(limit, x)
		}
	}
	if Affects("9.1", Rule{Version: "*", FromInc: "9.5", ToExc: "2025-01-13"}, false) != No {
		t.Error("it is older than what is affected")
	}
	if Affects("2025-02-01", Rule{Version: "*", ToExc: "2025-01-13"}, false) != No {
		t.Error("dates do compare with each other")
	}
}

func TestWithLetter(t *testing.T) {
	until := func(v string) Rule { return Rule{Version: "*", ToExc: v} }
	for _, c := range []struct {
		v string
		r Rule
		c Certainty
	}{
		{"X14.0.11", until("x14.3.5"), Confirmed}, {"X14.3.5", until("x14.3.5"), No}, {"x14.0", until("14.3"), Confirmed},
		{"r44p0", until("r44p1"), Confirmed}, {"r44p1", until("r44p1"), No}, {"b5693", until("b10261"), Confirmed},
		{"FW950.71", until("fw1010.51"), Confirmed}, {"h5.2.0", until("x9.1"), Probable}, {"14.0", until("x14.3"), Probable},
		{"RELEASE.2024-03-10T02-53-48Z", until("2024-10-13T13-34-11Z"), Confirmed},
		{"RELEASE.2024-12-18T13-15-44Z", until("release.2024-10-13t13-34-11z"), No},
		{"2025-01-10", until("2025-01-13"), Confirmed},
		{"15.2(7)E3", until("15.2(8)"), Confirmed}, {"15.2(7)E3", until("15.2(5)"), No}, {"9.16(4)14", until("9.16(4)18"), Confirmed},
		{"15.2(7)E3", Rule{Version: `15.2\(7\)e3`}, Confirmed}, {"15.2(7)E3", Rule{Version: "15.2(3)e"}, No},
		{"X14.0", Rule{Version: "x14.0.0"}, Confirmed}, {"eva-l19", Rule{Version: "eva-tl19"}, No}, {"r44p1", Rule{Version: "r44p2"}, No},
		{"v1.2", Rule{Version: "1.2"}, Confirmed}, {"d34c2ac447fe0490", until("9.2"), Probable}, {"16d1c045924fc6d4", until("9.2"), Probable},
	} {
		if x := Affects(c.v, c.r, false); x != c.c {
			t.Errorf("%s against %+v: %d, expected %d", c.v, c.r, x, c.c)
		}
	}
	if Compare("x14.3.5", "x14.10", false) != -1 || Compare("r44p1", "r44p0", false) != 1 {
		t.Error("order")
	}
}

func TestDpkg(t *testing.T) {
	for _, c := range [][2]string{
		{"1.0~rc1", "1.0"}, {"1.0-1~deb12u1", "1.0-1"}, {"1.9", "1.10"}, {"9.9", "1:0.1"}, {"1.0", "1.0a"},
		{"1.0a", "1.0+b1"}, {"3.0.13-0ubuntu3.9", "3.0.13-0ubuntu3.18"}, {"1.0~~", "1.0~"},
	} {
		if CompareDpkg(c[0], c[1]) != -1 || CompareDpkg(c[1], c[0]) != 1 {
			t.Error(c)
		}
	}
	if CompareDpkg("1.0", "0:1.0-0") != 0 {
		t.Error("epoch and revision are zero")
	}
}

func FuzzDpkg(f *testing.F) {
	f.Add("1:2.3-4~a", "0")
	f.Fuzz(func(t *testing.T, a, b string) {
		if CompareDpkg(a, b) != -CompareDpkg(b, a) || CompareDpkg(a, a) != 0 {
			t.Error("inconsistent order")
		}
		if Compare(a, b, false) != -Compare(b, a, false) {
			t.Error("inconsistent order")
		}
	})
}
