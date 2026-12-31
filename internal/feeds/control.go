package feeds

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

// control goes along with an update: what was chosen, and what was downloaded, to record it.
type control struct {
	settings map[string]Setting
	held     []held      // waiting for someone to accept them
	offline  atomic.Bool // the last site was not reached: the rest are tried only once
	accept   []string    // fingerprints of files whose sudden change was reviewed

	mu     sync.Mutex
	source string
	task   string
	files  map[string]file // by address
	used   []file
	halted []abrupt
}

type file struct {
	address, fingerprint string
	size, records        int
}

type controlKey struct{}

func fromContext(ctx context.Context) *control {
	if c, has := ctx.Value(controlKey{}).(*control); has {
		return c
	}
	return &control{}
}

func (c *control) start(source, task string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.source, c.task, c.files, c.used, c.halted = source, task, map[string]file{}, nil, nil
}

// address of a source: the chosen one or the official one.
func address(ctx context.Context, id string) string {
	if d := fromContext(ctx).settings[id].Address; d != "" {
		return d
	}
	o, _ := official(id)
	return o.Address
}

// bring downloads and takes the fingerprint of what arrived.
func bring(ctx context.Context, dir string) ([]byte, error) {
	b, err := fetch(ctx, dir)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	c := fromContext(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.files != nil {
		c.files[dir] = file{address: dir, fingerprint: hex.EncodeToString(h[:]), size: len(b)}
	}
	return b, nil
}

func registered(ctx context.Context, dir string) file {
	c := fromContext(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.files[dir]
}

// reuse presents again a downloaded file that serves another task: without its fingerprint, a
// halt could not be accepted.
func reuse(ctx context.Context, a file) {
	c := fromContext(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.files != nil {
		c.files[a.address] = a
	}
}

// used notes that a file passed the checks and was stored.
func used(ctx context.Context, dir string, n int) {
	c := fromContext(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	if a, has := c.files[dir]; has {
		a.records = n
		c.used = append(c.used, a)
	}
}

// abrupt: the new list strays too far from the previous one. Nothing is stored.
type abrupt struct {
	reasons []msg.M
	file    file
}

func (a abrupt) detail() msg.M { return msg.Join("; ", a.reasons...) }

func (a abrupt) err() error {
	return msg.E("sudden change, the previous list is kept: {reason}", "reason", a.detail())
}

type fileKey struct{}

// reviewing says which file is about to be stored: accepting a change only covers that content.
func reviewing(ctx context.Context, dir string) context.Context {
	return context.WithValue(ctx, fileKey{}, registered(ctx, dir))
}

// halt rejects a change that goes past the limit, unless someone has already accepted it.
func halt(ctx context.Context, changing, before, minimum int, limit float64, reason msg.M) error {
	a, _ := ctx.Value(fileKey{}).(file)
	c := fromContext(ctx)
	if a.fingerprint != "" && slices.Contains(c.accept, a.fingerprint) {
		return nil
	}
	known := msg.M{}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range c.held {
		if r.task != c.task {
			continue
		}
		if r.fingerprint == a.fingerprint {
			known = r.detail // still halted, even if what it was compared with was deleted
			break
		}
		if before == 0 && (r.address == "" || strings.HasPrefix(r.address, address(ctx, c.source))) {
			known = msg.T("a change was left unreviewed and there is no earlier data left to compare with")
		}
	}
	if known.Empty() {
		if before == 0 || changing <= minimum || float64(changing) <= float64(before)*limit {
			return nil
		}
	} else {
		reason = known
	}
	// A file may have several reasons: whoever accepts it has to see them all.
	i := slices.IndexFunc(c.halted, func(e abrupt) bool { return e.file == a })
	if i < 0 {
		c.halted = append(c.halted, abrupt{[]msg.M{reason}, a})
	} else if !slices.ContainsFunc(c.halted[i].reasons, func(m msg.M) bool { return m.Store() == reason.Store() }) {
		// What was already held gives the same reasons every time, all together: they are added only once.
		c.halted[i].reasons = append(c.halted[i].reasons, reason)
	}
	return abrupt{[]msg.M{reason}, a}.err()
}

type held struct {
	task, fingerprint, source, address, time string
	detail                                   msg.M
}

func readHeld(ctx context.Context, q vault.Querier) ([]held, error) {
	return vault.Read(ctx, q, "SELECT task, fingerprint, source, address, detail, time FROM held ORDER BY time, fingerprint", func(r *sql.Rows, x *held) error {
		var detail string
		err := r.Scan(&x.task, &x.fingerprint, &x.source, &x.address, &detail, &x.time)
		x.detail = msg.Load(detail)
		return err
	})
}

// Download is a line of the download history.
type Download struct {
	Time        string `json:"time"`
	Source      string `json:"source"`
	Address     string `json:"address"`
	Fingerprint string `json:"fingerprint"` // SHA-256 of the file as it arrived
	Size        int    `json:"size"`
	Result      string `json:"result"` // ok, halted or error
	Detail      msg.M  `json:"detail"`
}

const maxHistory = 2000

// record stores in the history what changed: repeating "nothing new" every two hours does not help.
func record(ctx context.Context, b *vault.Vault, c *control, failure error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	at := time.Now().Format(time.RFC3339)
	return b.Tx(ctx, func(tx *sql.Tx) error {
		add := func(a file, result string, detail msg.M) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO download(time, source, task, address, fingerprint, size, result, detail) VALUES(?,?,?,?,?,?,?,?)",
				at, c.source, c.task, a.address, a.fingerprint, a.size, result, detail.Store())
			return err
		}
		var id int64
		var lastResult, lastDetail string
		err := tx.QueryRowContext(ctx, "SELECT id, result, detail FROM download WHERE source=? AND task=? ORDER BY id DESC LIMIT 1",
			c.source, c.task).Scan(&id, &lastResult, &lastDetail)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		for _, a := range c.used {
			var fingerprint string
			err := tx.QueryRowContext(ctx, "SELECT fingerprint FROM download WHERE source=? AND address=? AND result='ok' ORDER BY id DESC LIMIT 1",
				c.source, a.address).Scan(&fingerprint)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if fingerprint != a.fingerprint {
				if err := add(a, "ok", msg.T("{n} record|{n} records", "n", a.records)); err != nil {
					return err
				}
				lastResult = "ok"
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM held WHERE task=? AND fingerprint=?", c.task, a.fingerprint); err != nil {
				return err
			}
		}
		if failure == nil {
			// An earlier problem is over even if the file is one already known.
			if lastResult != "" && lastResult != "ok" {
				if err := add(file{}, "ok", msg.T("back to normal")); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM held WHERE task=?", c.task); err != nil {
				return err
			}
		}
		for _, f := range c.halted {
			already, err := count(ctx, tx, "SELECT count(*) FROM held WHERE task=? AND fingerprint=?", c.task, f.file.fingerprint)
			if err != nil {
				return err
			}
			if already == 0 {
				if err := add(f.file, "halted", f.detail()); err != nil {
					return err
				}
			}
			// A newer one from the same address replaces the previous one: what is there now gets reviewed.
			if _, err := tx.ExecContext(ctx, "DELETE FROM held WHERE task=? AND address=?", c.task, f.file.address); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO held VALUES(?,?,?,?,?,?)",
				c.task, f.file.fingerprint, c.source, f.file.address, f.detail().Store(), at); err != nil {
				return err
			}
		}
		if failure != nil && len(c.halted) == 0 {
			detail := describe(failure)
			if len(c.used) == 0 && lastResult == "error" && lastDetail == detail.Store() {
				_, err = tx.ExecContext(ctx, "UPDATE download SET time=? WHERE id=?", at, id)
			} else {
				err = add(file{}, "error", detail)
			}
			if err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM download WHERE id <= (SELECT max(id) FROM download) - ?", maxHistory)
		return err
	})
}

func readDownload(r *sql.Rows, x *Download) error {
	var detail string
	err := r.Scan(&x.Time, &x.Source, &x.Address, &x.Fingerprint, &x.Size, &x.Result, &detail)
	x.Detail = msg.Load(detail)
	return err
}

const downloadColumns = "SELECT time, source, address, fingerprint, size, result, detail FROM download "

// History of what was downloaded, latest first.
func History(ctx context.Context, q vault.Querier, limit int) ([]Download, error) {
	return vault.Read(ctx, q, downloadColumns+"ORDER BY id DESC LIMIT ?", readDownload, limit)
}

// Halted is a file waiting for someone to accept it.
type Halted struct {
	Fingerprint string `json:"fingerprint"`
	Address     string `json:"address"`
	Detail      msg.M  `json:"detail"`
}

// Problem of a source that could not be brought up to date.
type Problem struct {
	Result string   `json:"result"` // halted or error
	Detail msg.M    `json:"detail"`
	Halted []Halted `json:"halted"`
}

// Problems of each source. What is halted goes first: it is waiting for someone.
func Problems(ctx context.Context, q vault.Querier) (map[string]Problem, error) {
	m := map[string]Problem{}
	xs, err := vault.Read(ctx, q, downloadColumns+"WHERE id IN (SELECT max(id) FROM download GROUP BY source, task) AND result='error' ORDER BY id", readDownload)
	if err != nil {
		return nil, err
	}
	for _, x := range xs {
		m[x.Source] = Problem{"error", x.Detail, []Halted{}}
	}
	rs, err := readHeld(ctx, q)
	for _, r := range rs {
		p := m[r.source]
		p.Result = "halted"
		// The same file may be halted in several tasks, and accepting it covers them all.
		_, system, _ := strings.Cut(r.task, "pkg:")
		detail := r.detail
		if system != "" && system != "windows" {
			detail = msg.Join(": ", msg.Text(strings.Replace(system, ":", " ", 1)), detail)
		}
		i := slices.IndexFunc(p.Halted, func(f Halted) bool { return f.Fingerprint == r.fingerprint })
		if i < 0 {
			p.Halted = append(p.Halted, Halted{r.fingerprint, r.address, detail})
		} else {
			p.Halted[i].Detail = msg.Join("; ", p.Halted[i].Detail, detail)
		}
		m[r.source] = p
	}
	return m, err
}

// notInNVD are the ones CISA lists and NVD does not have or withdrew.
const notInNVD = "FROM kev WHERE NOT EXISTS(SELECT 1 FROM cve WHERE cve.cve=kev.cve AND modified<>'')"

// Orphan is a vulnerability that CISA says is exploited and NVD does not have.
type Orphan struct {
	Name   string `json:"name"`
	Action string `json:"action"`
	Due    string `json:"due"`
	Added  string `json:"added"`
}

func Orphans(ctx context.Context, q vault.Querier) (map[string]Orphan, error) {
	xs := map[string]Orphan{}
	_, err := vault.Read(ctx, q, "SELECT cve, name, action, due, added "+notInNVD+`
		AND EXISTS(SELECT 1 FROM meta WHERE key='nvd' AND value<>'') ORDER BY added DESC LIMIT 10`, func(r *sql.Rows, x *Orphan) error {
		var cve string
		err := r.Scan(&cve, &x.Name, &x.Action, &x.Due, &x.Added)
		xs[cve] = *x
		return err
	})
	return xs, err
}

// Missing are the vulnerabilities that CISA says are exploited and NVD does not have or withdrew, newest first.
func Missing(ctx context.Context, q vault.Querier) ([]string, error) {
	return vault.Read(ctx, q, "SELECT cve "+notInNVD+" ORDER BY added DESC", scanText)
}

// Contradictions compares the sources with each other. A difference proves nothing, but someone has to look at it.
func Contradictions(ctx context.Context, q vault.Querier, missing []string, today time.Time) ([]msg.M, error) {
	values, err := readMarks(ctx, q, "key IN ('kev', 'epss', 'nvd')")
	if err != nil {
		return nil, err
	}
	out := []msg.M{}
	if values["kev"] != "" && values["nvd"] != "" {
		if n := len(missing); n > 0 {
			m := msg.T("KEV says {n} vulnerability is exploited, but NVD does not have it or withdrew it: {list}. It cannot be checked against your inventory, so look at it by hand.|KEV says {n} vulnerabilities are exploited, but NVD does not have them or withdrew them: {list}. They cannot be checked against your inventory, so look at them by hand.", "n", n, "list", missing)
			if n > 10 {
				m = msg.T("KEV says {n} vulnerabilities are exploited, but NVD does not have them or withdrew them: {list} and others. They cannot be checked against your inventory, so look at them by hand.", "n", n, "list", missing[:10])
			}
			out = append(out, m)
		}
	}
	// A frozen copy looks healthy: it downloads fine, but brings nothing new.
	for _, f := range []struct {
		key, name, shape string
		days             int
	}{{"kev", "KEV", "2006.01.02", 21}, {"epss", "EPSS", time.DateOnly, 4}, {"nvd", "NVD", time.RFC3339, 4}} {
		t, err := time.Parse(f.shape, values[f.key])
		d := int(today.Sub(t).Hours() / 24)
		switch {
		case err != nil && values[f.key] == "": // never downloaded
		case err != nil:
			out = append(out, msg.T("{source} does not say clearly what date it is from, so there is no way to know if it is up to date.", "source", f.name))
		case d < -1:
			out = append(out, msg.T("{source} has a date in the future: check where it is downloaded from, and whether the date on this computer is right.", "source", f.name))
		case d > f.days:
			out = append(out, msg.T("{source} has had nothing new for {n} day. It may be an old copy or a problem with the site.|{source} has had nothing new for {n} days. It may be an old copy or a problem with the site.", "source", f.name, "n", d))
		}
	}
	return out, nil
}
