//go:build unix

package vault

import (
	"os"
	"syscall"

	"github.com/vcarulla/sugaar/internal/msg"
)

// CreateFolder creates the data folder, if it is missing, only for this user. It also keeps other
// users from reading anything this program creates afterwards.
func CreateFolder(path string) error {
	syscall.Umask(0o077)
	return os.MkdirAll(path, 0o700)
}

// CreatePrivate creates a file that only this user can open. It must not exist.
func CreatePrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

func ownerOnly(path string) error {
	i, err := os.Stat(path)
	if err != nil {
		return err
	}
	if i.Mode().Perm()&0o077 != 0 {
		return msg.E("Other users can read {path}. Run: chmod 600", "path", path)
	}
	return nil
}
