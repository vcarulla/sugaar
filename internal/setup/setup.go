// Package setup leaves Sugaar installed for whoever is using the computer, with its icon. It needs no
// administrator rights, and never touches the data.
package setup

import (
	_ "embed"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	copies "github.com/vcarulla/sugaar/internal/program"
)

//go:embed icon.png
var iconPNG []byte

// QuietStart opens Sugaar without showing the browser, when signing in to the computer.
var QuietStart = []string{"--no-open", "open"}

// Environment for a program of Sugaar that this one starts: what was set for this one is not for the other.
func Environment(own ...string) []string {
	return append(slices.DeleteFunc(os.Environ(), func(x string) bool { return strings.HasPrefix(x, "SUGAAR_") }), own...)
}

func running() string { return copies.Here() }

// copyProgram leaves it in its place, even if the one there is open.
func copyProgram(from, to string) error { return copies.Copy(from, to, replace) }

func write(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// remove deletes files that may not be there.
func remove(paths ...string) error {
	var errs []error
	for _, p := range paths {
		if err := os.Remove(p); !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// desktopEntry is how Linux desktops know a program: for the menu and for what starts on its own.
func desktopEntry(program string, args ...string) []byte {
	quote := func(s string) string {
		s = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`", "$", `\$`).Replace(s)
		// The value itself is escaped again, and % announces a field.
		return `"` + strings.NewReplacer(`\`, `\\`, "%", "%%").Replace(s) + `"`
	}
	line := quote(program)
	for _, a := range args {
		line += " " + quote(a)
	}
	return []byte("[Desktop Entry]\nType=Application\nName=Sugaar\nComment=What to patch first\nExec=" + line +
		"\nIcon=sugaar\nTerminal=false\nCategories=System;Security;\n")
}
