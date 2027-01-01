package version

import "testing"

func TestReadRelease(t *testing.T) {
	for _, good := range []string{"0.1.2", "v0.1.2"} {
		if r, ok := ReadRelease(good); !ok || r != (Release{0, 1, 2}) {
			t.Error(good, r)
		}
	}
	for _, bad := range []string{"", "dev", "1.2", "1.2.3.4", "v1.2.3-rc1", "1.2.x", " 1.2.3", "1.2.3\n", "99999999999999999999.0.0", "-1.0.0", "<b>1.2.3"} {
		if r, ok := ReadRelease(bad); ok {
			t.Error(bad, r)
		}
	}
}

func TestBigChange(t *testing.T) {
	for _, c := range []struct {
		from, to Release
		big      bool
	}{{Release{0, 1, 2}, Release{0, 1, 9}, false}, {Release{0, 1, 2}, Release{0, 2, 0}, true}, {Release{0, 9, 9}, Release{1, 0, 0}, true},
		{Release{1, 1, 0}, Release{1, 2, 0}, false}, {Release{1, 9, 0}, Release{2, 0, 0}, true}, {Release{1, 0, 0}, Release{0, 9, 0}, false}} {
		if c.from.Big(c.to) != c.big {
			t.Error(c)
		}
	}
	if (Release{0, 1, 10}).Compare(Release{0, 1, 9}) <= 0 {
		t.Error("compared as text")
	}
}
