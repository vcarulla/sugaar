package main

import (
	"os/exec"
	"strings"
	"testing"
)

// The program comes without add-ons: each one is only there if it was asked for.
func TestNoAddonsByDefault(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-deps", ".").CombinedOutput()
	if err != nil {
		t.Fatalf("%s", out)
	}
	if strings.Contains(string(out), "github.com/vcarulla/sugaar/addons/") {
		t.Error("an add-on is included without asking")
	}
}
