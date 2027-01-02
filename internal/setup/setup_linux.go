package setup

import (
	"context"
	"errors"
	"os"
	"path/filepath"
)

// dir gives one of the folders of this person: the variable wins if it is a full path.
func dir(variable string, usual ...string) string {
	if d := os.Getenv(variable); filepath.IsAbs(d) {
		return d
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(append([]string{h}, usual...)...)
}

func program() string { return dir("", ".local", "bin", "sugaar") }
func menu() string {
	return filepath.Join(dir("XDG_DATA_HOME", ".local", "share"), "applications", "sugaar.desktop")
}
func icon() string {
	return filepath.Join(dir("XDG_DATA_HOME", ".local", "share"), "icons", "hicolor", "512x512", "apps", "sugaar.png")
}
func loginPath() string {
	return filepath.Join(dir("XDG_CONFIG_HOME", ".config"), "autostart", "sugaar.desktop")
}

func Application() string { return "" }

func unpack(_ context.Context, dir string, file []byte) (program string, leave func(), err error) {
	program = filepath.Join(dir, "sugaar")
	return program, func() {}, unpackTar(file, program)
}

func Installed() bool { return running() == program() }

// Replaceable tells whether Update can work.
func Replaceable() bool { return Installed() }

// Install leaves the program in ~/.local/bin and an entry in the menu of the desktop.
func Install(string) (string, error) {
	return program(), errors.Join(copyProgram(running(), program()), write(icon(), iconPNG), write(menu(), desktopEntry(program(), "open")))
}

func Uninstall() error { return remove(loginPath(), menu(), icon(), program()) }

func AtLogin() bool { return exists(loginPath()) }

// SetAtLogin takes effect the next time the person signs in.
func SetAtLogin(on bool) error {
	if !on {
		return remove(loginPath())
	}
	return write(loginPath(), desktopEntry(running(), QuietStart...))
}
