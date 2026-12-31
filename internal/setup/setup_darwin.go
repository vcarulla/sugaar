package setup

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func home(parts ...string) string {
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(append([]string{h}, parts...)...)
}

func app() string       { return home("Applications", "Sugaar.app") }
func loginPath() string { return home("Library", "LaunchAgents", loginName+".plist") }

// Application is Sugaar.app if the program is running from inside it.
func Application() string {
	a, _, inside := strings.Cut(running(), ".app/Contents/MacOS/")
	if !inside {
		return ""
	}
	return a + ".app"
}

// Installed: opened straight from the download, macOS runs it from a place that will not be there tomorrow.
func Installed() bool {
	a := Application()
	return a != "" && !strings.Contains(a, "/AppTranslocation/") && !strings.HasPrefix(a, "/Volumes/")
}

// Install leaves Sugaar.app in the applications of this person.
func Install(version string) (string, error) {
	target := app()
	if Application() == target {
		return target, nil
	}
	// First it is put together aside, so that a failure leaves the previous one as it was.
	fresh := target + ".new"
	if err := os.RemoveAll(fresh); err != nil {
		return "", err
	}
	defer os.RemoveAll(fresh)
	if err := Bundle(fresh, running(), version); err != nil {
		return "", err
	}
	if err := Seal(fresh); err != nil {
		return "", err
	}
	if err := os.RemoveAll(target); err != nil {
		return "", err
	}
	return target, os.Rename(fresh, target)
}

// Seal is a signature without an author: it only says that the parts belong together.
func Seal(app string) error {
	if b, err := exec.Command("/usr/bin/codesign", "--force", "--sign", "-", app).CombinedOutput(); err != nil {
		return fmt.Errorf("codesign: %w: %s", err, b)
	}
	return nil
}

func Uninstall() error { return errors.Join(SetAtLogin(false), os.RemoveAll(app())) }

func AtLogin() bool { return exists(loginPath()) }

// SetAtLogin takes effect the next time the person signs in.
func SetAtLogin(on bool) error {
	if !on {
		return remove(loginPath())
	}
	return write(loginPath(), loginItem(running(), QuietStart...))
}
