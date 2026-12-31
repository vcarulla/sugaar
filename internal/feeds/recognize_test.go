package feeds

import "testing"

func TestOwner(t *testing.T) {
	for _, c := range []struct {
		hint, vendor string
		owned        bool
	}{
		{"google", "google", true}, {"aria2", "aria2_project", true}, {"macpaw", "macpaw way ltd.", true}, {"7-zip", "7-zip", true},
		{"codex", "codexnotes", false}, {"go", "golang", false}, {"go", "go_ahead", false}, {"", "x", false}, {"x", "", false}, {"flameshot", "flameshot-org", true},
	} {
		if owner(c.hint, c.vendor) != c.owned {
			t.Error(c)
		}
	}
}
