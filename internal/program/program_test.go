package program

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCopy(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "a"), filepath.Join(dir, "new", "b")
	if err := os.WriteFile(from, []byte("program"), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 { // over the one from before too
		if err := Copy(from, to, os.Rename); err != nil {
			t.Fatal(err)
		}
	}
	if err := Copy(to, to, nil); err != nil {
		t.Error("onto itself:", err)
	}
	bad := errors.New("no")
	if err := Copy(from, to, func(string, string) error { return bad }); !errors.Is(err, bad) {
		t.Error(err)
	}
	if err := Copy(filepath.Join(dir, "missing"), to, os.Rename); !errors.Is(err, os.ErrNotExist) {
		t.Error(err)
	}
	b, err := os.ReadFile(to)
	xs, _ := os.ReadDir(filepath.Dir(to))
	if err != nil || string(b) != "program" || len(xs) != 1 {
		t.Error(string(b), err, xs)
	}
}
