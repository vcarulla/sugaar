package match

import (
	"testing"

	"github.com/vcarulla/sugaar/internal/version"
)

func TestLimitsThatAreNotVersions(t *testing.T) {
	for _, x := range []struct {
		limit, v string
		ok       bool
	}{{"1.29.5", "1.29.0", true}, {"r27", "1.29.0", false}, {"f0078ae", "0.5.0", false}, {"0078ae1", "0.5.0", false}, {"1.1.1k", "1.1.1", true}, {"20260101", "20250101", true},
		{"v2.0", "1.0", true}, {"r27", "r20", true}, {"9.0.0-rc1", "9.0.0", true}, {"1", "0.9", true}} {
		if version.Installable(x.limit, x.v) != x.ok {
			t.Error(x)
		}
	}
	// It is still affected, and the real version wins.
	c, fixed, latest := scope("1.0.0", []version.Rule{{Version: "*", ToExc: "r27"}, {Version: "*", ToExc: "1.2.0"}}, false)
	if c == "" || fixed != "1.2.0" || latest != "" {
		t.Error(c, fixed, latest)
	}
}
