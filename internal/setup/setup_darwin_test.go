package setup

import (
	"os"
	"path/filepath"
	"testing"
)

// There is never a second Sugaar: it goes over the one there is.
func TestWhereItGoes(t *testing.T) {
	dir, before := t.TempDir(), shared
	t.Cleanup(func() { shared = before })
	t.Setenv("HOME", filepath.Join(dir, "home"))
	shared = filepath.Join(dir, "all", "Sugaar.app")
	check := func(when, want string) {
		t.Helper()
		if got := app(); got != want {
			t.Errorf("%s: %s", when, got)
		}
	}
	check("none", own())
	if err := os.MkdirAll(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	check("in those of the computer", shared)
	other := filepath.Join(dir, "other", "Sugaar.app")
	t.Setenv(replacesKey, other)
	check("the one being replaced is gone", shared)
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	check("the one being replaced", other)
	t.Setenv(replacesKey, filepath.Dir(other))
	check("it is not an application", shared)
	t.Setenv(replacesKey, "")
	if err := os.Chmod(filepath.Dir(shared), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(shared), 0o700) })
	check("without permission", own())
}
