package vault

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
	_ "github.com/ncruces/go-sqlite3/vfs/xts" // registers the encryption
	"github.com/zalando/go-keyring"

	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/texts"
)

// Each step takes a file from one version to the next. Never edit one: append a new one.
//
// There are two files. Saving the public lists takes a while and locks its whole file: if they
// lived together, nobody could sign in or edit during an update. It also keeps your own data small,
// and that is the only file that needs a backup.
var (
	feedsSchema = []string{`
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL, time REAL NOT NULL);
CREATE TABLE kev(cve TEXT PRIMARY KEY, added TEXT NOT NULL, ransomware TEXT NOT NULL,
  action TEXT NOT NULL, name TEXT NOT NULL, due TEXT NOT NULL);
CREATE TABLE epss(cve TEXT PRIMARY KEY, epss REAL NOT NULL, percentile REAL NOT NULL);
CREATE TABLE cve(cve TEXT PRIMARY KEY, cvss REAL, cvss_ver TEXT NOT NULL, published TEXT NOT NULL,
  exploitation TEXT NOT NULL, vector TEXT NOT NULL, cwe TEXT NOT NULL, state TEXT NOT NULL,
  modified TEXT NOT NULL, detail BLOB NOT NULL, automatable TEXT NOT NULL DEFAULT '', impact TEXT NOT NULL DEFAULT '');
-- part: a, o, h as in NVD; f is what the vendor declared in CVEs that NVD has not analyzed.
-- key: the name without punctuation, to recognize the same product written differently.
CREATE TABLE product(id INTEGER PRIMARY KEY, part TEXT NOT NULL, vendor TEXT NOT NULL,
  name TEXT NOT NULL, cves INT NOT NULL DEFAULT 0, key TEXT NOT NULL DEFAULT '', UNIQUE(part, vendor, name));
CREATE INDEX product_name ON product(name);
CREATE INDEX product_key ON product(key);
CREATE TABLE rule(product INT NOT NULL, cve TEXT NOT NULL, ranges BLOB NOT NULL,
  PRIMARY KEY(product, cve)) WITHOUT ROWID;
CREATE INDEX rule_cve ON rule(cve);
CREATE TABLE pkg_rule(distro TEXT NOT NULL, cve TEXT NOT NULL, source TEXT NOT NULL,
  fixed TEXT NOT NULL, pro INT NOT NULL);
CREATE INDEX pkg_fix ON pkg_rule(distro, source, fixed);
CREATE INDEX pkg_cve ON pkg_rule(cve);
CREATE TABLE support(product TEXT NOT NULL, cycle TEXT NOT NULL, until TEXT NOT NULL,
  expired INT NOT NULL, latest TEXT NOT NULL);
-- Proper names, NVD identifiers and Docker images of what endoflife.date tracks.
CREATE TABLE known(product TEXT NOT NULL, label TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL);
CREATE INDEX known_value ON known(value);
`}
	ownSchema = []string{`
-- The detail is kept for a month; day_summary stays forever.
CREATE TABLE snapshot(day TEXT, cve TEXT, product TEXT, version TEXT, priority INT NOT NULL,
  PRIMARY KEY(day, cve, product, version));
CREATE TABLE day_summary(day TEXT NOT NULL, priority INT NOT NULL, n INT NOT NULL, PRIMARY KEY(day, priority)) WITHOUT ROWID;

-- locked: fields read by the host itself, which cannot be edited by hand.
CREATE TABLE inventory(id INTEGER PRIMARY KEY AUTOINCREMENT, product TEXT NOT NULL,
  version TEXT NOT NULL, component TEXT NOT NULL, environment TEXT NOT NULL,
  exposure TEXT NOT NULL CHECK(exposure IN ('internet', 'internal', 'unknown')),
  seen TEXT NOT NULL, note TEXT NOT NULL, origin TEXT NOT NULL, locked TEXT NOT NULL DEFAULT '');
-- view: what was known when deciding. If it changes later, the vulnerability shows up again.
CREATE TABLE decision(id INTEGER PRIMARY KEY AUTOINCREMENT, cve TEXT NOT NULL,
  component TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('mitigated', 'not_applicable', 'accepted')),
  reason TEXT NOT NULL, date TEXT NOT NULL, expires TEXT NOT NULL, view TEXT NOT NULL DEFAULT '');
-- The environment belongs to the host and its products inherit it.
CREATE TABLE host(name TEXT PRIMARY KEY, owner TEXT NOT NULL,
  importance TEXT NOT NULL CHECK(importance IN ('high', 'medium', 'low')), note TEXT NOT NULL, environment TEXT NOT NULL DEFAULT '');
CREATE TABLE place(place TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE base(origin TEXT NOT NULL, base TEXT NOT NULL, version TEXT NOT NULL);

-- language: empty follows the browser.
CREATE TABLE user(name TEXT PRIMARY KEY, password TEXT NOT NULL, created TEXT NOT NULL, language TEXT NOT NULL DEFAULT '');
-- detail and action are messages (see package msg): each person reads them in their own language.
CREATE TABLE log(id INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT NOT NULL,
  user TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL);
-- Languages added to this installation. The built-in ones travel inside the program.
CREATE TABLE language(code TEXT PRIMARY KEY, data TEXT NOT NULL);

CREATE TABLE setting(key TEXT PRIMARY KEY, value TEXT NOT NULL);
-- next: the new identity announced by the host; it only counts once used. server: which of Sugaar's
-- identities it last talked to (empty if the agent predates renewal).
CREATE TABLE agent(host TEXT PRIMARY KEY, fingerprint TEXT NOT NULL UNIQUE, enrolled TEXT NOT NULL, seen TEXT NOT NULL,
  program TEXT NOT NULL, platform TEXT NOT NULL, notices TEXT NOT NULL, uncatalogued TEXT NOT NULL, next TEXT NOT NULL DEFAULT '',
  renewed TEXT NOT NULL DEFAULT '', server TEXT NOT NULL DEFAULT '', addresses TEXT NOT NULL DEFAULT '');
CREATE UNIQUE INDEX agent_next ON agent(next) WHERE next<>'';
CREATE TABLE invitation(token TEXT PRIMARY KEY, host TEXT NOT NULL UNIQUE, expires INT NOT NULL, environment TEXT NOT NULL DEFAULT '');
-- Identities that are no longer valid: if someone uses one, it may have been copied.
CREATE TABLE old_fingerprint(fingerprint TEXT PRIMARY KEY, host TEXT NOT NULL, until INT NOT NULL);
-- Odd things a person should look at. Removed once reviewed; the log keeps them.
CREATE TABLE suspicion(id INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT NOT NULL, host TEXT NOT NULL, kind TEXT NOT NULL,
  detail TEXT NOT NULL, times INT NOT NULL, UNIQUE(host, kind));

CREATE TABLE catalog(name TEXT PRIMARY KEY, data TEXT NOT NULL);
-- task: a source may have several (one per Debian version); one succeeding must not hide another failing.
CREATE TABLE download(id INTEGER PRIMARY KEY AUTOINCREMENT, time TEXT NOT NULL, source TEXT NOT NULL, address TEXT NOT NULL,
  fingerprint TEXT NOT NULL, size INT NOT NULL, result TEXT NOT NULL, detail TEXT NOT NULL, task TEXT NOT NULL DEFAULT '');
CREATE INDEX download_source ON download(source, address);
-- Halted files nobody has accepted yet. Kept apart from the history so nothing later hides them.
CREATE TABLE held(task TEXT NOT NULL, fingerprint TEXT NOT NULL, source TEXT NOT NULL, address TEXT NOT NULL,
  detail TEXT NOT NULL, time TEXT NOT NULL, PRIMARY KEY(task, fingerprint));
CREATE TABLE custom(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
  format TEXT NOT NULL CHECK(format IN ('csv', 'csaf')), address TEXT NOT NULL, time TEXT NOT NULL, skipped INT NOT NULL);
CREATE TABLE notice(source INT NOT NULL, cve TEXT NOT NULL, product TEXT NOT NULL, rules TEXT NOT NULL,
  exploited INT NOT NULL, cvss REAL NOT NULL, note TEXT NOT NULL);
CREATE INDEX notice_source ON notice(source);
CREATE INDEX notice_cve ON notice(cve);
`, `
-- What each person chose to see, as JSON.
ALTER TABLE user ADD COLUMN view TEXT NOT NULL DEFAULT '';
`, `
-- A language that was always there became optional: whoever could already use it keeps it.
-- Without data, the texts are the ones that come with the program, if it has them.
INSERT OR IGNORE INTO language SELECT 'es', '' WHERE EXISTS (SELECT 1 FROM user);
`, `
-- Add-ons chosen here and what each one keeps. The row with an empty key says that it was added.
CREATE TABLE addon(name TEXT NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY(name, key)) WITHOUT ROWID;
`, `
-- What stopped affecting each place, once its host showed it. It stays forever, once for each vulnerability.
-- by_hand: a person typed the new version, instead of the host reporting it. new: empty if it was uninstalled.
-- waiting: the patch list of its new system is missing. back: day it was seen again.
CREATE TABLE fixed(component TEXT NOT NULL, kind TEXT NOT NULL, product TEXT NOT NULL, cve TEXT NOT NULL,
  host TEXT NOT NULL, old TEXT NOT NULL, new TEXT NOT NULL, priority INT NOT NULL, kev INT NOT NULL, time TEXT NOT NULL,
  by_hand INT NOT NULL, waiting INT NOT NULL, back TEXT NOT NULL DEFAULT '', PRIMARY KEY(component, kind, product, cve)) WITHOUT ROWID;
CREATE INDEX fixed_time ON fixed(time);
CREATE INDEX fixed_host ON fixed(host);
-- every: minutes between reports of a host, 0 for the same as the others. asked: when a person asked for one that
-- has not arrived. listens: its agent knows how to ask about both.
CREATE TABLE pace(host TEXT PRIMARY KEY, every INT NOT NULL DEFAULT 0, asked INT NOT NULL DEFAULT 0, listens INT NOT NULL DEFAULT 0);
`}
)

// ExactDecisions: a decision used to cover every host whose name contained its text. Now it covers a single
// one, so the old ones are shared out among those they reached. It is part of a migration: do not change it.
const ExactDecisions = `
CREATE TEMP TABLE spread AS SELECT d.id, n.name FROM decision d
  JOIN (SELECT component AS name FROM inventory UNION SELECT place FROM place) n
  ON d.component<>'*' AND instr(lower(n.name), lower(d.component))>0;
INSERT INTO decision(cve, component, state, reason, date, expires, view)
  SELECT d.cve, r.name, d.state, d.reason, d.date, d.expires, d.view FROM spread r JOIN decision d USING(id)
  WHERE NOT EXISTS (SELECT 1 FROM decision x WHERE x.cve=d.cve AND lower(x.component)=lower(r.name)) ORDER BY d.id;
DELETE FROM decision WHERE id IN (SELECT id FROM spread)
  AND NOT EXISTS (SELECT 1 FROM spread r WHERE r.id=decision.id AND lower(r.name)=lower(decision.component));
DROP TABLE spread;
`

// Querier is what a database and a transaction have in common.
type Querier interface {
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
	PrepareContext(ctx context.Context, q string) (*sql.Stmt, error)
}

// File is an open database.
type File struct {
	*sql.DB
	writes *atomic.Int64
}

// Vault joins your own data with the public lists, which can only be read from here.
type Vault struct {
	File
	Sources File // to save the lists
}

func (b *Vault) Close() error { return errors.Join(b.File.Close(), b.Sources.Close()) }

// Writes grows after each transaction of this program: whoever keeps something computed knows when it is old.
func (b *Vault) Writes() int64 { return b.File.writes.Load() + b.ListWrites() }

// ListWrites counts only those of the public lists.
func (b *Vault) ListWrites() int64 { return b.Sources.writes.Load() }

// Open creates the database and its key the first time.
func Open(ctx context.Context, folder string, keys Keyring) (*Vault, error) {
	if err := CreateFolder(folder); err != nil {
		return nil, err
	}
	path := filepath.Join(folder, "sugaar.db")
	_, err := os.Stat(path)
	fresh := errors.Is(err, fs.ErrNotExist)
	if err != nil && !fresh {
		return nil, err
	}
	k, err := keys.Read()
	if errors.Is(err, keyring.ErrNotFound) {
		if !fresh {
			return nil, msg.E("The key of this database is missing. If you have the recovery copy, load it with: sugaar key load")
		}
		k = newKey()
		err = keys.Save(k)
	}
	if err != nil {
		return nil, err
	}
	return openWith(ctx, folder, k)
}

func openWith(ctx context.Context, folder, k string) (*Vault, error) {
	path := filepath.Join(folder, "sources.db")
	sources, err := openFile(ctx, path, k, "", feedsSchema)
	if err != nil {
		return nil, err
	}
	// Attached read-only, so writing your own data does not wait for the lists.
	own, err := openFile(ctx, filepath.Join(folder, "sugaar.db"), k,
		"ATTACH '"+strings.ReplaceAll(uri(path), "'", "''")+"?vfs=xts&mode=ro&hexkey="+k+"' AS sources; "+
			// What is read again and again stays in memory: every page read from the disk has to be decrypted.
			"PRAGMA sources.cache_size=-32000", ownSchema)
	if err != nil {
		sources.Close()
		return nil, err
	}
	return &Vault{own, sources}, nil
}

func openFile(ctx context.Context, path, k, attach string, schema []string) (File, error) {
	secure := "ON"
	if attach == "" {
		secure = "OFF" // public lists: rewritten whole
	}
	db, err := driver.Open(uri(path)+"?vfs=xts", func(c *sqlite3.Conn) error {
		// The key goes in a PRAGMA and not in the address, so that it never shows up in errors.
		err := c.Exec("PRAGMA hexkey='" + k + "'; PRAGMA busy_timeout=30000; " +
			"PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA journal_size_limit=33554432; " +
			"PRAGMA temp_store=memory; PRAGMA secure_delete=" + secure)
		if err == nil && attach != "" && c.Exec(attach) != nil {
			err = msg.E("The public lists (sources.db) could not be opened.") // the original error contains the key
		}
		return err
	})
	if err != nil {
		return File{}, err
	}
	db.SetMaxOpenConns(4)
	b := File{db, new(atomic.Int64)}
	if err := b.migrate(ctx, schema); err != nil {
		db.Close()
		if errors.Is(err, sqlite3.NOTADB) {
			err = msg.E("The key does not belong to this database, or the file is damaged.")
		}
		return File{}, err
	}
	return b, nil
}

// uri keeps C:/ without a slash in front: this SQLite would take it as part of the name.
func uri(path string) string {
	path = filepath.ToSlash(path)
	start := "file:"
	if strings.HasPrefix(path, "/") {
		start = "file://"
	}
	return start + (&url.URL{Path: path}).EscapedPath()
}

func (b File) migrate(ctx context.Context, migrations []string) error {
	return b.Tx(ctx, func(tx *sql.Tx) error {
		var v int
		if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
			return err
		}
		if v > len(migrations) {
			return msg.E("The database belongs to a newer version of Sugaar: update the program.")
		}
		for ; v < len(migrations); v++ {
			if _, err := tx.ExecContext(ctx, migrations[v]); err != nil {
				return fmt.Errorf("migration %d: %w", v+1, err)
			}
			if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version=%d", v+1)); err != nil {
				return err
			}
		}
		return nil
	})
}

// Tx does everything or nothing.
func (b File) Tx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := b.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := f(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	b.writes.Add(1)
	return nil
}

// Stamp records when a source was downloaded.
func Stamp(ctx context.Context, q Querier, key, value string) error {
	_, err := q.ExecContext(ctx, "INSERT OR REPLACE INTO meta VALUES(?,?,?)", key, value,
		float64(time.Now().UnixMilli())/1000)
	return err
}

// LogAction records who did what. Both texts are messages: each person reads them in their language.
func LogAction(ctx context.Context, q Querier, user string, action, detail msg.M) error {
	// Text from many places ends up here: it is cleaned once, for all of them.
	detail = detail.Map(func(s string) string { return texts.Shorten(texts.Clean(s), 1000) })
	_, err := q.ExecContext(ctx, "INSERT INTO log(time, user, action, detail) VALUES(?,?,?,?)",
		time.Now().Format(time.RFC3339), user, action.Store(), detail.Store())
	return err
}

// Read passes each row through read. It returns an empty list, never nil, for the JSON.
func Read[T any](ctx context.Context, q Querier, statement string, read func(*sql.Rows, *T) error, args ...any) ([]T, error) {
	rows, err := q.QueryContext(ctx, statement, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var t T
		if err := read(rows, &t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
