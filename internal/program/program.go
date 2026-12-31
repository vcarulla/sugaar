// Package program copies the running program to where it will stay installed.
package program

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Here is the running program, following links. Empty if the system does not tell.
func Here() string {
	p, err := os.Executable()
	if err != nil {
		return ""
	}
	if real, err := filepath.EvalSymlinks(p); err == nil {
		p = real
	}
	return p
}

// Copy leaves it complete or not at all: the one in its place may be open. place takes the finished copy there.
func Copy(from, to string, place func(fresh, to string) error) error {
	if from == to {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	r, err := os.Open(from)
	if err != nil {
		return err
	}
	defer r.Close()
	w, err := os.CreateTemp(filepath.Dir(to), ".sugaar-*")
	if err != nil {
		return err
	}
	defer os.Remove(w.Name())
	_, err = io.Copy(w, r)
	if err := errors.Join(err, w.Chmod(0o755), w.Close()); err != nil {
		return err
	}
	return place(w.Name(), to)
}
