//go:build unix

package agent

import (
	"os"
	"syscall"

	"github.com/vcarulla/sugaar/internal/msg"
)

// Prepare creates the folder for the private key, or checks that the existing one can be trusted.
func Prepare(folder string) error {
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return err
	}
	i, err := os.Stat(folder)
	if err != nil {
		return err
	}
	s, ok := i.Sys().(*syscall.Stat_t)
	if !i.IsDir() || i.Mode().Perm()&0o077 != 0 || !ok || int(s.Uid) != os.Geteuid() {
		return msg.E("The folder {folder} must belong to you and to nobody else (chmod 700)", "folder", folder)
	}
	return nil
}

// ownedBy gives the file to the owner of the folder: if root reports by hand, the service must still be
// able to read its identity.
// It is changed on the open file: by name, the owner of the folder could put another one in its place.
func ownedBy(f *os.File, folder string) error {
	d, err := os.Stat(folder)
	if err != nil {
		return err
	}
	s, ok := d.Sys().(*syscall.Stat_t)
	if !ok || int(s.Uid) == os.Geteuid() {
		return nil
	}
	return f.Chown(int(s.Uid), int(s.Gid))
}
