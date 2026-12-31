// Package vault keeps everything in SQLite databases encrypted with AES-256-XTS.
package vault

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/zalando/go-keyring"

	"github.com/vcarulla/sugaar/internal/msg"
)

const service = "sugaar"

var keyShape = regexp.MustCompile(`^[0-9a-f]{128}$`)

// Folder is where the data goes unless another one is chosen.
func Folder() (string, error) {
	if d := os.Getenv("SUGAAR_DATA"); d != "" {
		return filepath.Abs(d)
	}
	base := ""
	switch runtime.GOOS {
	case "windows":
		base = os.Getenv("LocalAppData") // not copied to other machines with the profile
	case "linux":
		base = os.Getenv("XDG_DATA_HOME")
		if home, err := os.UserHomeDir(); base == "" && err == nil {
			base = filepath.Join(home, ".local", "share")
		}
	default:
		base, _ = os.UserConfigDir()
	}
	if base == "" {
		return "", msg.E("Your user folder was not found: choose one with --data.")
	}
	return filepath.Join(base, "sugaar"), nil
}

// Keyring keeps the database key: in the system or, if asked, in a separate file.
type Keyring struct {
	File    string // empty = the system's secure store
	account string
}

func NewKeyring(folder, file string) Keyring {
	s := sha256.Sum256([]byte(folder))
	return Keyring{File: file, account: hex.EncodeToString(s[:8])}
}

func (r Keyring) Read() (string, error) {
	var k string
	if r.File != "" {
		b, err := os.ReadFile(r.File)
		if errors.Is(err, fs.ErrNotExist) {
			return "", keyring.ErrNotFound
		} else if err != nil {
			return "", err
		}
		if err := ownerOnly(r.File); err != nil {
			return "", err
		}
		k = strings.TrimSpace(string(b))
	} else {
		var err error
		if k, err = keyring.Get(service, r.account); errors.Is(err, keyring.ErrNotFound) {
			return "", err
		} else if err != nil {
			return "", msg.E("The system key store could not be used ({err}). On a server without a desktop, choose a file with --key-file.", "err", err)
		}
	}
	if !keyShape.MatchString(k) {
		return "", msg.E("The stored key does not have the expected format.")
	}
	return k, nil
}

// Save never overwrites an existing key: without it the data cannot be recovered.
func (r Keyring) Save(k string) error {
	if !keyShape.MatchString(k) {
		return msg.E("The key must have 128 hexadecimal digits.")
	}
	if previous, err := r.Read(); err == nil {
		if previous == k {
			return nil
		}
		return msg.E("A different key is already stored.")
	} else if !errors.Is(err, keyring.ErrNotFound) {
		return err
	}
	if r.File == "" {
		return keyring.Set(service, r.account, k)
	}
	f, err := os.OpenFile(r.File, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(k + "\n"); err != nil {
		return errors.Join(err, f.Close())
	}
	return errors.Join(f.Sync(), f.Close())
}

func newKey() string {
	b := make([]byte, 64) // AES-256-XTS uses two 256-bit keys
	_, _ = rand.Read(b)   // never fails: the program stops if there is no randomness
	return hex.EncodeToString(b)
}

func ownerOnly(path string) error {
	if runtime.GOOS == "windows" {
		return nil // Windows permissions do not show in the file mode
	}
	i, err := os.Stat(path)
	if err != nil {
		return err
	}
	if i.Mode().Perm()&0o077 != 0 {
		return msg.E("Other users can read {path}. Run: chmod 600", "path", path)
	}
	return nil
}
