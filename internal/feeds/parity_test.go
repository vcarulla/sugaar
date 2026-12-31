package feeds

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

// TestReal loads the real lists and measures. Turned on with SUGAAR_FEEDS=<folder with the .json.gz
// and .meta files of NVD, and eol.json>.
func TestReal(t *testing.T) {
	dir := os.Getenv("SUGAAR_FEEDS")
	if dir == "" {
		t.Skip("no files")
	}
	before := fetch
	defer func() { fetch = before }()
	fetch = func(_ context.Context, d string) ([]byte, error) {
		return os.ReadFile(filepath.Join(dir, filepath.Base(d)))
	}
	b, ctx := fresh(t), t.Context()
	measure := func(what string, f func() (int, error)) {
		start := time.Now()
		n, err := f()
		if err != nil {
			t.Fatal(what, err)
		}
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		t.Log(what, n, time.Since(start).Round(time.Millisecond), "memory requested from the system:", m.Sys>>20, "MB")
	}
	nvd := func() (int, error) { return updateNVD(ctx, b, func(msg.M) {}) }
	measure("all", nvd)
	measure("no changes", nvd)
	measure("index", func() (int, error) { return countProducts(ctx, b) })
	if _, err := b.Sources.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	var pages, size int64
	b.Sources.QueryRow("PRAGMA page_count").Scan(&pages)
	b.Sources.QueryRow("PRAGMA page_size").Scan(&size)
	t.Log("MB on disk:", pages*size>>20)
	rows, _ := b.Sources.Query("SELECT name, sum(pgsize)>>20 FROM dbstat GROUP BY 1 HAVING sum(pgsize)>1e6 ORDER BY 2 DESC")
	for rows != nil && rows.Next() {
		var n string
		var x int
		rows.Scan(&n, &x)
		t.Log(" ", n, x, "MB")
	}
}

func fresh(t *testing.T) *vault.Vault {
	keyring.MockInit()
	dir := t.TempDir()
	b, err := vault.Open(t.Context(), dir, vault.NewKeyring(dir, ""))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return b
}
