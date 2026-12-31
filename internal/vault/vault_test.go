package vault

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/vcarulla/sugaar/internal/msg"
)

func TestEncrypted(t *testing.T) {
	keyring.MockInit()
	ctx, dir := t.Context(), t.TempDir()
	keys := NewKeyring(dir, "")
	b, err := Open(ctx, dir, keys)
	if err != nil {
		t.Fatal(err)
	}
	if err := LogAction(ctx, b, "ana", msg.Text("test"), msg.Text("very-secret-host")); err != nil {
		t.Fatal(err)
	}
	// While the database is open, the data may be in the file or in its journal: both are checked.
	check := func() {
		files, _ := filepath.Glob(filepath.Join(dir, "*"))
		if len(files) == 0 {
			t.Fatal("there are no files")
		}
		for _, a := range files {
			if i, _ := os.Stat(a); os.PathSeparator == '/' && i.Mode().Perm() != 0o600 {
				t.Errorf("%s: permissions %v", filepath.Base(a), i.Mode())
			}
			c, err := os.ReadFile(a)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(c, []byte("SQLite format")) || bytes.Contains(c, []byte("very-secret-host")) {
				t.Errorf("%s has unencrypted data", filepath.Base(a))
			}
		}
	}
	check()
	b.Close()
	check()

	b, err = Open(ctx, dir, keys)
	if err != nil {
		t.Fatal("could not reopen:", err)
	}
	var d string
	if err := b.QueryRowContext(ctx, "SELECT detail FROM log").Scan(&d); err != nil || d != "very-secret-host" {
		t.Fatal(d, err)
	}
	b.Close()

	_, err = openWith(ctx, dir, newKey())
	if err == nil || !strings.Contains(err.Error(), "The key does not belong") {
		t.Error("opened with another key:", err)
	}
	// Without the key, no new one is created over it: the data would be lost.
	keyring.MockInit()
	if _, err = Open(ctx, dir, keys); err == nil || !strings.Contains(err.Error(), "key of this database is missing") {
		t.Error(err)
	}
	if _, err := keys.Read(); err == nil {
		t.Error("generated a new key for an existing database")
	}
}

func TestKeyInFile(t *testing.T) {
	dir := t.TempDir()
	keys := NewKeyring(dir, filepath.Join(dir, "key"))
	k := newKey()
	if err := keys.Save(k); err != nil {
		t.Fatal(err)
	}
	if got, err := keys.Read(); err != nil || got != k {
		t.Fatal(err)
	}
	if keys.Save(newKey()) == nil {
		t.Error("overwrote an existing key")
	}
	if os.PathSeparator == '/' {
		os.Chmod(keys.File, 0o644)
		if _, err := keys.Read(); err == nil {
			t.Error("accepted a key that others can read")
		}
	}
}

// While the lists are being saved, which can take minutes, people must be able to sign in and edit.
func TestListsDoNotBlockData(t *testing.T) {
	keyring.MockInit()
	ctx, dir := t.Context(), filepath.Join(t.TempDir(), "with space and 'quote'")
	b, err := Open(ctx, dir, NewKeyring(dir, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	err = b.Sources.Tx(ctx, func(tx *sql.Tx) error {
		if err := Stamp(ctx, tx, "kev", "x"); err != nil {
			return err
		}
		short, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		return b.Tx(short, func(own *sql.Tx) error { return LogAction(short, own, "ana", msg.Text("signed in"), msg.M{}) })
	})
	if err != nil {
		t.Fatal(err)
	}
	var v string
	if err := b.QueryRow("SELECT value FROM meta").Scan(&v); err != nil || v != "x" {
		t.Error(v, err)
	}
	if Stamp(ctx, b, "kev", "y") == nil {
		t.Error("the lists must only be writable through Sources")
	}
}
