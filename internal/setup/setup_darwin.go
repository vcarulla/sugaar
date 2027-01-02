package setup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func home(parts ...string) string {
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(append([]string{h}, parts...)...)
}

// The .dmg is dragged to the applications of the computer, and Install uses those of this person.
var shared = "/Applications/Sugaar.app"

func own() string { return home("Applications", "Sugaar.app") }

// app is where Sugaar goes: over the one there is, so that there are never two.
func app() string {
	if a := os.Getenv(replacesKey); filepath.IsAbs(a) && strings.HasSuffix(a, ".app") && exists(a) {
		return a
	}
	if exists(shared) && writable(filepath.Dir(shared)) {
		return shared
	}
	return own()
}

func writable(folder string) bool { return unix.Access(folder, unix.W_OK) == nil }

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

// Replaceable tells whether Update can work.
func Replaceable() bool { return Installed() && writable(filepath.Dir(Application())) }

// unpack opens the disk image, without showing it on the desktop.
func unpack(ctx context.Context, dir string, file []byte) (program string, leave func(), err error) {
	image, disk := filepath.Join(dir, "sugaar.dmg"), filepath.Join(dir, "disk")
	if err := errors.Join(os.WriteFile(image, file, 0o600), os.Mkdir(disk, 0o700)); err != nil {
		return "", nil, err
	}
	if b, err := exec.CommandContext(ctx, "/usr/bin/hdiutil", "attach", "-quiet", "-nobrowse", "-readonly", "-mountpoint", disk, image).CombinedOutput(); err != nil {
		return "", nil, fmt.Errorf("hdiutil: %w: %s", err, b)
	}
	leave = func() { _ = exec.Command("/usr/bin/hdiutil", "detach", "-quiet", "-force", disk).Run() }
	return filepath.Join(disk, "Sugaar.app", "Contents", "MacOS", "sugaar"), leave, nil
}

// Install leaves Sugaar.app among the applications.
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
	before := target + ".old"
	if err := os.RemoveAll(before); err != nil {
		return "", err
	}
	if err := os.Rename(target, before); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := os.Rename(fresh, target); err != nil {
		_ = os.Rename(before, target)
		return "", err
	}
	err := os.RemoveAll(before)
	if target == shared { // the one that earlier versions left there
		err = errors.Join(err, os.RemoveAll(own()))
	}
	if AtLogin() {
		err = errors.Join(err, write(loginPath(), loginItem(filepath.Join(target, "Contents", "MacOS", "sugaar"), QuietStart...)))
	}
	return target, err
}

// Seal is a signature without an author: it only says that the parts belong together.
func Seal(app string) error {
	if b, err := exec.Command("/usr/bin/codesign", "--force", "--sign", "-", app).CombinedOutput(); err != nil {
		return fmt.Errorf("codesign: %w: %s", err, b)
	}
	return nil
}

func Uninstall() error {
	err := errors.Join(SetAtLogin(false), os.RemoveAll(own()))
	if exists(shared) {
		err = errors.Join(err, os.RemoveAll(shared))
	}
	return err
}

func AtLogin() bool { return exists(loginPath()) }

// SetAtLogin takes effect the next time the person signs in.
func SetAtLogin(on bool) error {
	if !on {
		return remove(loginPath())
	}
	return write(loginPath(), loginItem(running(), QuietStart...))
}
