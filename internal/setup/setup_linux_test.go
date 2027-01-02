package setup

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The new program is the one that installs itself, and only if it is the version that was asked for.
func TestUpdate(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	mark := filepath.Join(t.TempDir(), "installed")
	script := "#!/bin/sh\ncase \"$*\" in version) echo 'sugaar 0.1.4 linux/amd64';; *install) echo \"$*\" > '" + mark + "';; esac\n"
	file := packed(t, tar.TypeReg, "sugaar", script)
	if err := Update(t.Context(), "0.1.5", file); err == nil {
		t.Error("it accepted another version")
	}
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("it was installed before checking it")
	}
	if err := Update(t.Context(), "0.1.4", file); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(mark); !strings.HasSuffix(strings.TrimSpace(string(b)), "install") {
		t.Errorf("%q", b)
	}
	bad := packed(t, tar.TypeReg, "sugaar", strings.Replace(script, "echo \"$*\"", "exit 1; echo", 1))
	if Update(t.Context(), "0.1.4", bad) == nil {
		t.Error("an installation that failed was taken as good")
	}
}
