package match

import "testing"

func TestUpgradeTo(t *testing.T) {
	redis := []Support{{Cycle: "8.10", Latest: "8.10.5"}, {Cycle: "8.8", Until: "2027-01-29", Latest: "8.8.6"},
		{Cycle: "8.6", Until: "2026-11-25", Latest: "8.6.10"}, {Cycle: "8.2", Until: "2030-09-01", Latest: "8.2.13"},
		{Cycle: "8.0", Until: "2026-12-01", Latest: "8.0.6"}, {Cycle: "7.4", Until: "2029-12-01", Latest: "7.4.12"}}
	for _, c := range []struct {
		cycles        []Support
		current, want string
	}{
		{redis, "8.0", "8.2.13"},               // the nearest, not the latest
		{redis, "8.6", "8.10.5"},               // 8.8 expires in a month
		{redis[1:], "8.6", "8.8.6"},            // unless there is no other
		{redis, "8.10", ""},                    // nothing further up
		{[]Support{{Cycle: "lts"}}, "8.0", ""}, // without a number it cannot be sorted
		{[]Support{{Cycle: "13"}}, "12", "13"}, // without a known latest, the branch
		{[]Support{{Cycle: "13", Expired: true}}, "12", ""},
	} {
		if x := upgradeTo(c.cycles, c.current, "2026-12-30"); x != c.want {
			t.Errorf("%s: %q, want %q", c.current, x, c.want)
		}
	}
}
