package setup

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func wellFormed(t *testing.T, b []byte) {
	t.Helper()
	for d := xml.NewDecoder(bytes.NewReader(b)); ; {
		if _, err := d.Token(); err == io.EOF {
			return
		} else if err != nil {
			t.Fatal(err, string(b))
		}
	}
}

func TestBundle(t *testing.T) {
	dir := t.TempDir()
	program := filepath.Join(dir, "p")
	if err := os.WriteFile(program, []byte("program"), 0o600); err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(dir, "Sugaar.app")
	for range 2 { // again over the previous one
		if err := Bundle(app, program, `1.0<&"`); err != nil {
			t.Fatal(err)
		}
	}
	info, _ := os.ReadFile(filepath.Join(app, "Contents", "Info.plist"))
	wellFormed(t, info)
	inside := filepath.Join(app, "Contents", "MacOS", "sugaar")
	if b, err := os.ReadFile(inside); err != nil || string(b) != "program" {
		t.Error(string(b), err)
	}
	if i, err := os.Stat(inside); err != nil || runtime.GOOS != "windows" && i.Mode().Perm() != 0o755 {
		t.Error(i, err)
	}
	if left, _ := filepath.Glob(filepath.Join(app, "Contents", "MacOS", ".sugaar-*")); len(left) > 0 {
		t.Error(left)
	}
	x, _ := os.ReadFile(filepath.Join(app, "Contents", "Resources", "sugaar.icns"))
	if string(x[:4]) != "icns" || int(binary.BigEndian.Uint32(x[4:])) != len(x) || int(binary.BigEndian.Uint32(x[12:])) != len(x)-8 {
		t.Error("the icon is badly wrapped")
	}
}

func TestLoginItem(t *testing.T) {
	b := loginItem(`/Users/a & b/<x>/sugaar`, QuietStart...)
	wellFormed(t, b)
	if !strings.Contains(string(b), "<string>--no-open</string><string>open</string>") {
		t.Error(string(b))
	}
}

func TestDesktopEntry(t *testing.T) {
	s := string(desktopEntry("/home/a b/$x\"%`\\/sugaar", "open"))
	if !strings.Contains(s, "\nExec=\"/home/a b/\\\\$x\\\\\"%%\\\\`\\\\\\\\/sugaar\" \"open\"\n") {
		t.Error(s)
	}
}
