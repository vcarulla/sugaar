package setup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func packed(t *testing.T, kind byte, name, body string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	h := &tar.Header{Name: name, Typeflag: kind, Mode: 0o755}
	if kind == tar.TypeReg {
		h.Size = int64(len(body))
	} else {
		h.Linkname = body
	}
	if err := w.WriteHeader(h); err != nil {
		t.Fatal(err)
	}
	if kind == tar.TypeReg {
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	w.Close()
	z.Close()
	return b.Bytes()
}

func TestUnpackTar(t *testing.T) {
	dir := t.TempDir()
	to := filepath.Join(dir, "in", "program")
	if err := os.Mkdir(filepath.Dir(to), 0o700); err != nil {
		t.Fatal(err)
	}
	for what, file := range map[string][]byte{"another path": packed(t, tar.TypeReg, "../sugaar", "x"), "a link": packed(t, tar.TypeSymlink, "sugaar", "/bin/sh"),
		"cut": packed(t, tar.TypeReg, "sugaar", "x")[:20], "not a tar": []byte("x"), "empty": nil} {
		if unpackTar(file, to) == nil {
			t.Error(what, "was accepted")
		}
	}
	if xs, _ := filepath.Glob(filepath.Join(dir, "*")); len(xs) != 1 {
		t.Error("something was left outside:", xs)
	}
	if err := unpackTar(packed(t, tar.TypeReg, "sugaar", "program"), to); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(to); err != nil || string(b) != "program" {
		t.Error(string(b), err)
	}
}

func TestInstaller(t *testing.T) {
	for want, x := range map[string][2]string{"sugaar-0.1.3-macos.dmg": {"darwin", "arm64"}, "sugaar-0.1.3-linux-amd64.tar.gz": {"linux", "amd64"},
		"sugaar-setup-0.1.3-windows-arm64.exe": {"windows", "arm64"}} {
		if got := Installer("0.1.3", x[0], x[1]); got != want {
			t.Error(got, want)
		}
	}
}

func TestEnvironment(t *testing.T) {
	t.Setenv("SUGAAR_X", "1")
	e := Environment("SUGAAR_Y=2")
	for _, x := range e {
		if x == "SUGAAR_X=1" {
			t.Error("it kept what was for this program")
		}
	}
	if e[len(e)-1] != "SUGAAR_Y=2" || len(e) < 2 {
		t.Error(e)
	}
}
