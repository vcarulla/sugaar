package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestMacService(t *testing.T) {
	f := filepath.Join(t.TempDir(), "x.plist")
	if err := os.WriteFile(f, buildService("/Users/a & b/<sugaar>"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := exec.Command("/usr/bin/plutil", "-extract", "ProgramArguments.0", "raw", f).CombinedOutput()
	if s := strings.TrimSpace(string(b)); err != nil || s != "/Users/a & b/<sugaar>" {
		t.Error(s, err)
	}
	for n, want := range []string{"agent", "run"} {
		b, err := exec.Command("/usr/bin/plutil", "-extract", "ProgramArguments."+strconv.Itoa(n+1), "raw", f).CombinedOutput()
		if s := strings.TrimSpace(string(b)); err != nil || s != want {
			t.Error(s, err)
		}
	}
	if !strings.HasSuffix(definition(), "/Library/LaunchAgents/sugaar.agent.plist") {
		t.Error(definition())
	}
}
