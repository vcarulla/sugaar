package agent

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/vcarulla/sugaar/internal/msg"
	copies "github.com/vcarulla/sugaar/internal/program"
)

const service = "sugaar.agent"

// It runs with the account of whoever installs it, while logged in: reading what is installed needs no
// administrator rights.
const serviceText = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>ProgramArguments</key><array><string>%s</string><string>agent</string><string>run</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>ThrottleInterval</key><integer>60</integer>
<key>ProcessType</key><string>Background</string>
<key>Umask</key><integer>63</integer>
</dict></plist>
`

func Folder() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, "Library/Application Support/SugaarAgent")
}

func definition() string {
	return filepath.Join(filepath.Dir(filepath.Dir(Folder())), "LaunchAgents", service+".plist")
}

func buildService(program string) []byte {
	var p bytes.Buffer
	_ = xml.EscapeText(&p, []byte(program)) // writing to memory does not fail
	return fmt.Appendf(nil, serviceText, service, p.String())
}

func launchctl(x ...string) error {
	b, err := exec.Command("/bin/launchctl", x...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl %s: %w: %s", x[0], err, strings.TrimSpace(string(b)))
	}
	return nil
}

func session() string { return "gui/" + strconv.Itoa(os.Getuid()) }

func Install(ctx context.Context, code string, _ Options) error {
	if os.Geteuid() == 0 {
		return msg.E("On macOS it is installed without sudo, with the account that uses the computer")
	}
	folder := Folder()
	if err := Prepare(folder); err != nil {
		return err
	}
	program := filepath.Join(folder, "sugaar-agent")
	if err := copies.Copy(copies.Here(), program, os.Rename); err != nil {
		return err
	}
	if err := Join(ctx, folder, code); err != nil {
		return err // if there was an agent already, it stays as it was
	}
	d := definition()
	if err := os.MkdirAll(filepath.Dir(d), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(d, buildService(program), 0o644); err != nil {
		return err
	}
	_ = launchctl("bootout", session()+"/"+service) // fails if it was not there
	if err := launchctl("bootstrap", session(), d); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(folder, "sugaar")) // where it was before having its own program
	return nil
}

// Uninstall removes the service, the program and the identity.
func Uninstall() error {
	_ = launchctl("bootout", session()+"/"+service) // fails if it was not running
	err := os.Remove(definition())
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	return errors.Join(err, os.RemoveAll(Folder()))
}

// AsService is not needed on macOS: launchd runs the normal command.
func AsService(string, bool) (bool, error) { return false, nil }
