package setup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

// replacesKey tells the installation which Sugaar.app it takes the place of. Only macOS needs it: on the others there
// is a single place.
const replacesKey = "SUGAAR_REPLACES"

// maxProgram is the most a program can take once unpacked.
const maxProgram = 200 << 20

// Installer is the name of the published file for a system. The one for Windows installs itself, because of its name.
func Installer(version, system, chip string) string {
	switch system {
	case "windows":
		return "sugaar-setup-" + version + "-windows-" + chip + ".exe"
	case "darwin":
		return "sugaar-" + version + "-macos.dmg"
	}
	return "sugaar-" + version + "-" + system + "-" + chip + ".tar.gz"
}

// AgentFile is the name of the published agent for a system. It does not have the version, so that the address of the
// last one never changes.
func AgentFile(system, chip string) string {
	switch system {
	case "windows":
		return "sugaar-agent-windows-" + chip + ".exe"
	case "darwin":
		return "sugaar-agent-macos.tar.gz"
	}
	return "sugaar-agent-" + system + "-" + chip + ".tar.gz"
}

// Update puts another version in the place of the running one, which goes on until it is closed. The file is the
// published installer, already checked. The new program installs itself, so it must keep understanding "version" and
// "install".
func Update(ctx context.Context, version string, file []byte) (err error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	dir, err := os.MkdirTemp("", "sugaar-update-") // private: nobody else can change what is about to run
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	fresh, leave, err := unpack(ctx, dir, file)
	if err != nil {
		return err
	}
	defer leave()
	// Before touching anything: it runs on this computer, and is the version it says.
	out, err := quiet(exec.CommandContext(ctx, fresh, "version")).Output()
	if err != nil {
		return fmt.Errorf("version: %w", err)
	}
	if f := strings.Fields(string(out)); len(f) < 2 || f[0] != "sugaar" || f[1] != version {
		return fmt.Errorf("it is not version %s", version)
	}
	c := quiet(exec.CommandContext(ctx, fresh, "-lang", "en", "install"))
	c.Env = Environment(replacesKey + "=" + Application())
	if b, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("install: %w: %s", err, bytes.TrimSpace(b))
	}
	return nil
}

// unpackTar leaves the program of a .tar.gz, and nothing else it may have.
func unpackTar(file []byte, to string) error {
	z, err := gzip.NewReader(bytes.NewReader(file))
	if err != nil {
		return err
	}
	for r := tar.NewReader(z); ; {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			return errors.New("the program is missing")
		} else if err != nil {
			return err
		}
		if h.Name != "sugaar" || h.Typeflag != tar.TypeReg {
			continue
		}
		if h.Size > maxProgram {
			return errors.New("the program is too big")
		}
		b, err := io.ReadAll(io.LimitReader(r, maxProgram))
		if err != nil {
			return err
		}
		return os.WriteFile(to, b, 0o700)
	}
}
