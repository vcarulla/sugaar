package main

import (
	"os"
	"runtime"
	"strings"
	"testing"
)

func TestCodeIsNotInArguments(t *testing.T) {
	const web = "http://127.0.0.1:8787/#signup=secret"
	target, remove, err := withoutCode(t.TempDir(), web)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(target, "secret") {
		t.Fatal(target)
	}
	if runtime.GOOS == "linux" {
		return
	}
	b, err := os.ReadFile(target)
	if err != nil || !strings.Contains(string(b), web) {
		t.Fatal(err, string(b))
	}
	if i, _ := os.Stat(target); runtime.GOOS != "windows" && i.Mode().Perm() != 0o600 {
		t.Error(i.Mode())
	}
	remove()
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Error("it was not deleted")
	}
}
