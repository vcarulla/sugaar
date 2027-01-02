package setup

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// Icon is also the one shown next to the clock.
//
//go:embed icon.ico
var Icon []byte

const registered = `Software\Microsoft\Windows\CurrentVersion\Uninstall\Sugaar`

func folder() string  { return filepath.Join(os.Getenv("LocalAppData"), "Programs", "Sugaar") }
func program() string { return filepath.Join(folder(), "sugaar.exe") }
func icon() string    { return filepath.Join(folder(), "sugaar.ico") }
func menu(parts ...string) string {
	return filepath.Join(append([]string{os.Getenv("AppData"), "Microsoft", "Windows", "Start Menu", "Programs"}, parts...)...)
}
func entry() string     { return menu("Sugaar.lnk") }
func loginPath() string { return menu("Startup", "Sugaar.lnk") }

func Application() string { return "" }

func unpack(_ context.Context, dir string, file []byte) (program string, leave func(), err error) {
	program = filepath.Join(dir, "sugaar.exe")
	return program, func() {}, os.WriteFile(program, file, 0o700)
}

func Installed() bool { return strings.EqualFold(running(), program()) }

// Replaceable tells whether Update can work.
func Replaceable() bool { return Installed() }

// Install leaves the program with those of this person, an entry in the Start menu and another in the
// list of installed applications, from where it can be uninstalled.
func Install(version string) (string, error) {
	err := errors.Join(copyProgram(running(), program()), write(icon(), Icon))
	if err == nil {
		err = shortcut(entry(), "open")
	}
	if err != nil {
		return "", err
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, registered, registry.SET_VALUE)
	if err != nil {
		return "", err
	}
	defer k.Close()
	return program(), errors.Join(k.SetStringValue("DisplayName", "Sugaar"), k.SetStringValue("DisplayVersion", version),
		k.SetStringValue("DisplayIcon", icon()), k.SetStringValue("InstallLocation", folder()),
		k.SetStringValue("UninstallString", `"`+program()+`" uninstall`), k.SetDWordValue("NoModify", 1), k.SetDWordValue("NoRepair", 1))
}

func Uninstall() error {
	err := registry.DeleteKey(registry.CURRENT_USER, registered)
	if errors.Is(err, registry.ErrNotExist) {
		err = nil
	}
	if exists(program()) {
		err = errors.Join(err, aside(program()))
	}
	return errors.Join(err, remove(loginPath(), entry()), os.RemoveAll(folder()))
}

func AtLogin() bool { return exists(loginPath()) }

// SetAtLogin takes effect the next time the person signs in.
func SetAtLogin(on bool) error {
	if !on {
		return remove(loginPath())
	}
	return shortcut(loginPath(), strings.Join(QuietStart, " "))
}

// The paths travel in the environment: inside the command, a quote in one would change what it does.
const shortcutText = `$ErrorActionPreference='Stop'; $s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:SUGAAR_LINK); ` +
	`$s.TargetPath=$env:SUGAAR_TARGET; $s.Arguments=$env:SUGAAR_ARGS; $s.IconLocation=$env:SUGAAR_ICON; $s.WindowStyle=7; $s.Save()`

func shortcut(link, args string) error {
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		return err
	}
	c := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
		"-NoProfile", "-NonInteractive", "-Command", shortcutText)
	c.Env = append(os.Environ(), "SUGAAR_LINK="+link, "SUGAAR_TARGET="+program(), "SUGAAR_ARGS="+args, "SUGAAR_ICON="+icon())
	if b, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("shortcut: %w: %s", err, b)
	}
	return nil
}

// aside moves a program that may be running: Windows does not let it be deleted or written, but it can be renamed.
func aside(path string) error {
	// Those of other times: one that is still running cannot be deleted, and waits for the next.
	before, _ := filepath.Glob(filepath.Join(os.TempDir(), "sugaar-old-*"))
	for _, x := range before {
		_ = os.RemoveAll(x)
	}
	d, err := os.MkdirTemp("", "sugaar-old-")
	if err != nil {
		return err
	}
	if os.Rename(path, filepath.Join(d, "sugaar.exe")) == nil {
		return nil
	}
	os.Remove(d)
	old := path + ".old" // the temporary folder may be on another disk
	_ = remove(old)
	return os.Rename(path, old)
}

func replace(fresh, path string) error {
	if exists(path) {
		if err := aside(path); err != nil {
			return err
		}
	}
	return os.Rename(fresh, path)
}
