package main

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestAddons(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "with_extra.go"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	available, err := listAddons(dir)
	if err != nil || !slices.Equal(available, []string{"extra"}) {
		t.Fatal(available, err)
	}
	for text, wanted := range map[string]string{"": "", none: "", "extra": "extra", " extra ,extra": "extra"} {
		if ids, err := choose(text, available); err != nil || strings.Join(ids, ",") != wanted {
			t.Error(text, ids, err)
		}
	}
	for _, bad := range []string{"x", "extra,", "extra x", "-o"} {
		if ids, err := choose(bad, available); err == nil {
			t.Error(bad, ids)
		}
	}
	for typed, wanted := range map[string]string{"y\n": "a", "\n": none, "no\n": none, "YES\n": "a"} {
		if x, err := ask(strings.NewReader(typed), io.Discard, []string{"a"}); err != nil || x != wanted {
			t.Error(typed, x, err)
		}
	}
}
