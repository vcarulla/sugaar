//go:build unix

package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrepare(t *testing.T) {
	d := filepath.Join(t.TempDir(), "a", "b")
	for range 2 {
		if err := Prepare(d); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if Prepare(d) == nil {
		t.Error("accepted a folder that others can read")
	}
}
