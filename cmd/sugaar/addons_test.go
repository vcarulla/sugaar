package main

import (
	"os/exec"
	"strings"
	"testing"
)

// The add-ons of the project are in the program, turned off, and building with their tag leaves them out.
func TestAddonsCanBeLeftOut(t *testing.T) {
	for tags, has := range map[string]bool{"": true, "without_alerts": false} {
		out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", "-tags", tags, ".").CombinedOutput()
		if err != nil {
			t.Fatalf("%s", out)
		}
		if strings.Contains(string(out), "github.com/vcarulla/sugaar/addons/alerts") != has {
			t.Errorf("tags %q: the add-on should be there: %v", tags, has)
		}
	}
}
