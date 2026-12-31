package feeds

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

const (
	feedName = "nvdcve-2.0-"

	// VendorPart marks the products named by the vendor and not by NVD.
	VendorPart = "f"

	firstYear = 2002
	// The file of changes covers 8 days. Past this span, the years are checked.
	changesScope = 7 * 24 * time.Hour
	yearsAtOnce  = 2 // each year is held in memory
)

type feedMeta struct {
	date time.Time
	sum  string
}

func readMeta(ctx context.Context, name string) (feedMeta, error) {
	raw, err := fetch(ctx, address(ctx, "nvd")+feedName+name+".meta")
	if err != nil {
		return feedMeta{}, err
	}
	var m feedMeta
	for l := range strings.Lines(string(raw)) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), ":")
		switch k {
		case "lastModifiedDate":
			if m.date, err = time.Parse(time.RFC3339, v); err != nil {
				return m, err
			}
		case "sha256":
			m.sum = strings.ToLower(v)
		}
	}
	if m.date.After(time.Now().Add(24 * time.Hour)) {
		return m, msg.E("NVD has a date in the future")
	}
	if m.date.IsZero() || len(m.sum) != 64 {
		return m, errNVDFormat
	}
	return m, nil
}

// readFeed reads an NVD file without holding it whole in memory, and verifies its checksum.
func readFeed(gz []byte, sum string) ([]nvdRow, error) {
	z, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	input := bufio.NewReaderSize(io.TeeReader(io.LimitReader(z, 4<<30), h), 1<<20)
	d, rows, total, c := json.NewDecoder(input), []nvdRow(nil), -1, newCompressor()
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errNVDFormat
	}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return nil, err
		}
		switch k {
		case "totalResults":
			if err := d.Decode(&total); err != nil {
				return nil, err
			}
		case "vulnerabilities":
			if t, err := d.Token(); err != nil || t != json.Delim('[') {
				return nil, errNVDFormat
			}
			for d.More() {
				var v struct{ CVE nvdItem }
				if err := d.Decode(&v); err != nil {
					return nil, err
				}
				if v.CVE.ID == "" {
					return nil, errNVDFormat
				}
				rows = append(rows, v.CVE.row(c))
			}
			if _, err := d.Token(); err != nil {
				return nil, err
			}
		default:
			var nothing json.RawMessage
			if err := d.Decode(&nothing); err != nil {
				return nil, err
			}
		}
	}
	if _, err := io.Copy(io.Discard, input); err != nil {
		return nil, err
	}
	if len(rows) != total {
		return nil, msg.E("NVD is incomplete: {n} of {total}", "n", len(rows), "total", total)
	}
	if sum != "" && hex.EncodeToString(h.Sum(nil)) != sum {
		return nil, errChecksum
	}
	return rows, nil
}

var (
	errChecksum  = msg.E("the NVD file does not match its checksum")
	errNVDFormat = msg.E("NVD changed its format")
)

// saveNVD stores only what changed. It returns how many CVEs it touched.
func saveNVD(ctx context.Context, b *vault.Vault, rows []nvdRow, mark, value string) (int, error) {
	n := 0
	err := b.Sources.Tx(ctx, func(tx *sql.Tx) error {
		var failure error
		prepare := func(s string) *sql.Stmt {
			st, err := tx.PrepareContext(ctx, s)
			failure = errors.Join(failure, err)
			return st
		}
		previous := prepare("SELECT modified FROM cve WHERE cve=?")
		removeRules := prepare("DELETE FROM rule WHERE cve=?")
		remove := prepare("DELETE FROM cve WHERE cve=?1 AND NOT EXISTS(SELECT 1 FROM pkg_rule WHERE cve=?1)")
		// Until NVD gives a score, the one from Microsoft, Ubuntu or Debian stays.
		put := prepare(`INSERT INTO cve VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(cve) DO UPDATE SET
			cvss=coalesce(excluded.cvss, cvss), cvss_ver=iif(excluded.cvss IS NULL, cvss_ver, excluded.cvss_ver),
			vector=iif(excluded.cvss IS NULL, vector, excluded.vector), published=excluded.published,
			exploitation=excluded.exploitation, cwe=excluded.cwe, state=excluded.state,
			modified=excluded.modified, detail=excluded.detail,
			automatable=excluded.automatable, impact=excluded.impact`)
		search := prepare("SELECT id FROM product WHERE part=? AND vendor=? AND name=?")
		add := prepare("INSERT INTO product(part, vendor, name, key) VALUES(?,?,?,?) RETURNING id")
		rule := prepare("INSERT INTO rule VALUES(?,?,?)")
		if failure != nil {
			return failure
		}
		ids := map[key]int64{}
		product := func(k key) (int64, error) {
			if id, has := ids[k]; has {
				return id, nil
			}
			var id int64
			err := search.QueryRowContext(ctx, k.part, k.vendor, k.name).Scan(&id)
			if errors.Is(err, sql.ErrNoRows) {
				err = add.QueryRowContext(ctx, k.part, k.vendor, k.name, catalog.Key(k.name)).Scan(&id)
			}
			ids[k] = id
			return id, err
		}
		known, losing := 0, 0
		for _, f := range rows {
			var before string
			err := previous.QueryRowContext(ctx, f.cve).Scan(&before)
			present := err == nil
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if before != "" && before >= f.modified { // the other sources leave it empty
				continue
			}
			if present {
				had, err := affected(removeRules.ExecContext(ctx, f.cve))
				if err != nil {
					return err
				}
				if before != "" {
					known++
					if f.rejected || len(f.ranges) == 0 && had > 0 {
						losing++
					}
				}
			}
			if f.rejected {
				if before != "" {
					if _, err := remove.ExecContext(ctx, f.cve); err != nil {
						return err
					}
				}
				continue
			}
			n++
			if _, err := put.ExecContext(ctx, f.values...); err != nil {
				return err
			}
			for _, x := range f.ranges {
				id, err := product(x.key)
				if err != nil {
					return err
				}
				if _, err := rule.ExecContext(ctx, id, f.cve, x.ranges); err != nil {
					return err
				}
			}
		}
		if err := halt(ctx, losing, known, 1000, 0.1,
			msg.T("{n} of {total} changed vulnerabilities would be withdrawn or left without affected products", "n", losing, "total", known)); err != nil {
			return err
		}
		return vault.Stamp(ctx, tx, mark, value)
	})
	return n, err
}

// loadFeed downloads a file and stores it. If it was replaced just then, it tries again.
func loadFeed(ctx context.Context, b *vault.Vault, write *sync.Mutex, name, mark string, m feedMeta, value func(feedMeta) string) (int, error) {
	for attempt := 0; ; attempt++ {
		dir := address(ctx, "nvd") + feedName + name + ".json.gz"
		gz, err := bring(ctx, dir)
		if err != nil {
			return 0, err
		}
		rows, err := readFeed(gz, m.sum)
		if errors.Is(err, errChecksum) && attempt == 0 {
			if m, err = readMeta(ctx, name); err != nil {
				return 0, err
			}
			continue
		}
		if err != nil {
			return 0, err
		}
		write.Lock()
		defer write.Unlock()
		n, err := saveNVD(reviewing(ctx, dir), b, rows, mark, value(m))
		if err == nil {
			used(ctx, dir, n)
		}
		return n, err
	}
}

func feedDate(m feedMeta) string { return m.date.UTC().Format(time.RFC3339) }

func years() (as []string) {
	for a := time.Now().UTC().Year(); a >= firstYear; a-- { // newest first
		as = append(as, strconv.Itoa(a))
	}
	return as
}

// readMarks gives what was noted about each download.
func readMarks(ctx context.Context, q vault.Querier, where string) (map[string]string, error) {
	marks := map[string]string{}
	_, err := vault.Read(ctx, q, "SELECT key, value FROM meta WHERE "+where, func(r *sql.Rows, _ *struct{}) error {
		var k, v string
		err := r.Scan(&k, &v)
		marks[k] = v
		return err
	})
	return marks, err
}

// updateNVD brings the whole database the first time, and only the changes afterwards. It tells
// nobody which products matter.
func updateNVD(ctx context.Context, b *vault.Vault, step func(msg.M)) (int, error) {
	marks, err := readMarks(ctx, b, "key='nvd' OR key LIKE 'nvd:%'")
	if err != nil {
		return 0, err
	}
	changes, err := readMeta(ctx, "modified")
	if err != nil {
		return 0, err
	}
	until, _ := time.Parse(time.RFC3339, marks["nvd"])
	total := 0
	var write sync.Mutex
	if changes.date.Sub(until) > changesScope {
		if total, err = updateYears(ctx, b, &write, marks, step); err != nil {
			return total, err
		}
	} else if feedDate(changes) == marks["nvd"] {
		return 0, vault.Stamp(ctx, b.Sources, "nvd", marks["nvd"])
	}
	n, err := loadFeed(ctx, b, &write, "modified", "nvd", changes, feedDate)
	debug.FreeOSMemory()
	return total + n, err
}

func updateYears(ctx context.Context, b *vault.Vault, write *sync.Mutex, marks map[string]string, step func(msg.M)) (int, error) {
	var (
		group    sync.WaitGroup
		mu       sync.Mutex
		total    int
		failures []error
		turn     = make(chan struct{}, yearsAtOnce)
	)
	for _, a := range years() {
		group.Go(func() {
			turn <- struct{}{}
			defer func() { <-turn }()
			if ctx.Err() != nil {
				return
			}
			m, err := readMeta(ctx, a)
			n := 0
			if err == nil && marks["nvd:"+a] != m.sum {
				n, err = loadFeed(ctx, b, write, a, "nvd:"+a, m, func(m feedMeta) string { return m.sum })
			} else if errors.Is(err, errMissing) && a == strconv.Itoa(time.Now().UTC().Year()) {
				err = nil // in the first days of January it is not published yet
			}
			mu.Lock()
			defer mu.Unlock()
			total += n
			if err != nil {
				failures = append(failures, about(a, err))
				return
			}
			step(msg.T("NVD {year}: {n} vulnerability|NVD {year}: {n} vulnerabilities", "year", a, "n", n))
		})
	}
	group.Wait()
	if len(failures) < 2 || ctx.Err() != nil {
		return total, errors.Join(append(failures, ctx.Err())...)
	}
	return total, &several{msg.T("several years failed: {list}", "list", describeAll(failures)), failures}
}

// countProducts rebuilds the index that sorts the search results.
func countProducts(ctx context.Context, b *vault.Vault) (int, error) {
	var n int
	err := b.Sources.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE product SET cves=coalesce(c.n, 0) FROM product p LEFT JOIN
			(SELECT product, count(*) n FROM rule GROUP BY 1) c ON c.product=p.id WHERE p.id=product.id`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM product WHERE cves=0"); err != nil {
			return err
		}
		unkeyed, err := vault.Read(ctx, tx, "SELECT id, name FROM product WHERE key=''", func(r *sql.Rows, x *struct {
			id   int64
			name string
		}) error {
			return r.Scan(&x.id, &x.name)
		})
		if err != nil {
			return err
		}
		err = insert(ctx, tx, "UPDATE product SET key=? WHERE id=?", func(put func(...any) error) error {
			for _, x := range unkeyed {
				if err := put(cmp.Or(catalog.Key(x.name), "?"), x.id); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		if n, err = count(ctx, tx, "SELECT count(*) FROM product"); err != nil {
			return err
		}
		return vault.Stamp(ctx, tx, "index", strconv.Itoa(n))
	})
	if err != nil {
		return n, err
	}
	// Gives back the space that was freed, for example by a change of format.
	var free, pages int
	if err := b.Sources.QueryRowContext(ctx, "SELECT freelist_count, page_count FROM pragma_freelist_count, pragma_page_count").Scan(&free, &pages); err != nil {
		return n, err
	}
	if free*4 > pages {
		if _, err := b.Sources.ExecContext(ctx, "VACUUM"); err != nil {
			return n, err
		}
	}
	// If someone is reading it cannot be trimmed: that is not an error.
	_, _ = b.Sources.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
	return n, nil
}
