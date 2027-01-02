// Package feeds downloads the public lists and stores them.
//
// Privacy: only whole lists are requested. All the requests reveal is which distributions there are
// and whether there is Windows; hosts, products and versions never leave.
package feeds

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/dates"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/texts"
	"github.com/vcarulla/sugaar/internal/vault"
)

const maxDownload = 400 << 20

// Pause before trying again.
var Pause = 6500 * time.Millisecond

var errMissing = msg.E("not published")

var client = &http.Client{Timeout: 20 * time.Minute, CheckRedirect: redirect}

// redirect only follows within the same site and encrypted: nobody sends us elsewhere.
func redirect(p *http.Request, previous []*http.Request) error {
	if len(previous) > 5 {
		return msg.E("too many redirects")
	}
	if p.URL.Scheme != "https" || p.URL.Host != previous[0].URL.Host {
		return errRedirect
	}
	return nil
}

type capKey struct{}

// capOf tells how much can be downloaded: less if the source is not an official one.
func capOf(ctx context.Context) int64 {
	if n, has := ctx.Value(capKey{}).(int64); has {
		return n
	}
	return maxDownload
}

// ErrOffline: the site was not even reached.
var ErrOffline = msg.E("no connection")

// NoInternet replaces the errors of each list when none could be reached.
var NoInternet = msg.T("There is no internet connection.")

var errRedirect = msg.E("the site tried to send us to another address, which was not followed")

func wait(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// fetch is a variable so it can be tested without a network.
var fetch = func(ctx context.Context, dir string) ([]byte, error) {
	var last error
	for i := range 4 {
		if i > 1 && errors.Is(last, ErrOffline) || i > 0 && fromContext(ctx).offline.Load() {
			break // the site was not reached: insisting right away does not help
		}
		if i > 0 {
			if err := wait(ctx, Pause*time.Duration(i)); err != nil {
				return nil, err
			}
		}
		body, final, err := try(ctx, dir)
		if err == nil || final {
			return body, err
		}
		last = err
	}
	return nil, last
}

func try(ctx context.Context, dir string) (body []byte, final bool, err error) {
	return tryWith(ctx, client, dir)
}

func tryWith(ctx context.Context, client *http.Client, dir string) (body []byte, final bool, err error) {
	if !strings.HasPrefix(dir, "https://") {
		return nil, true, msg.E("only https downloads are allowed")
	}
	p, err := http.NewRequestWithContext(ctx, http.MethodGet, dir, nil)
	if err != nil {
		return nil, true, err
	}
	p.Header.Set("User-Agent", "security-feed-client/1.0")
	if strings.HasPrefix(dir, address(ctx, "microsoft")) {
		p.Header.Set("Accept", "application/json") // otherwise it sends XML
	}
	r, err := client.Do(p)
	if err != nil {
		var op *net.OpError
		if errors.As(err, &op) && op.Op == "dial" {
			err = about(p.URL.Host, ErrOffline)
		}
		var ours *msg.M
		if errors.As(err, &ours) {
			err = ours // without the English text that net/http puts around it
		}
		return nil, ctx.Err() != nil || errors.Is(err, errRedirect), err
	}
	defer r.Body.Close()
	if r.StatusCode == http.StatusNotFound {
		return nil, true, errMissing
	}
	if r.StatusCode != http.StatusOK {
		return nil, false, msg.E("the site answered {status}", "status", r.Status)
	}
	limit := capOf(ctx)
	if limit < maxDownload && r.ProtoMajor < 2 && r.ContentLength < 0 && len(r.TransferEncoding) == 0 && !r.Uncompressed {
		// A cut would look the same as the end. Official ones do not go through here: they have their own checks.
		return nil, true, msg.E("the site does not say how big the file is, so there is no way to know if it arrived complete")
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if int64(len(b)) > limit {
		return nil, true, msg.E("the download is too big")
	}
	return b, false, err
}

// about says what an error refers to.
func about(what string, err error) error {
	return msg.E("{what}: {err}", "what", what, "err", err)
}

// several is a group of errors: it reads as one message and keeps every cause.
type several struct {
	message msg.M
	causes  []error
}

func (s *several) Error() string   { return s.message.String() }
func (s *several) Unwrap() []error { return append([]error{&s.message}, s.causes...) }

// together joins the errors there are, if any.
func together(errs ...error) error {
	errs = slices.DeleteFunc(errs, func(e error) bool { return e == nil })
	switch len(errs) {
	case 0:
		return nil
	case 1:
		return errs[0]
	}
	return &several{msg.Join("; ", describeAll(errs)...), errs}
}

func describeAll(errs []error) (ms []msg.M) {
	for _, e := range errs {
		ms = append(ms, describe(e))
	}
	return ms
}

// describe gives the message of an error, or its technical text if it has none.
func describe(err error) msg.M {
	if m, ok := msg.For(err); ok {
		return m
	}
	return msg.Of(err)
}

// scanText is for the queries of a single column.
func scanText(r *sql.Rows, s *string) error { return r.Scan(s) }

func count(ctx context.Context, q vault.Querier, query string, args ...any) (n int, err error) {
	err = q.QueryRowContext(ctx, query, args...).Scan(&n)
	return n, err
}

// affected tells how many rows a statement changed.
func affected(r sql.Result, err error) (int, error) {
	if err != nil {
		return 0, err
	}
	n, err := r.RowsAffected()
	return int(n), err
}

// insert reuses one prepared statement for many rows.
func insert(ctx context.Context, tx *sql.Tx, statement string, rows func(put func(...any) error) error) error {
	st, err := tx.PrepareContext(ctx, statement)
	if err != nil {
		return err
	}
	defer st.Close()
	return rows(func(v ...any) error {
		_, err := st.ExecContext(ctx, v...)
		return err
	})
}

// NoDate takes the place of a date that cannot be understood. It cannot be empty: it is how a CVE is known to be in KEV.
const NoDate = "?"

func LoadKEV(ctx context.Context, b *vault.Vault, raw []byte) (int, error) {
	var d struct {
		CatalogVersion  string
		Vulnerabilities []struct {
			CveID, DateAdded, KnownRansomwareCampaignUse, RequiredAction, VulnerabilityName, DueDate string
		}
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return 0, err
	}
	n := len(d.Vulnerabilities)
	if n < 1000 {
		return 0, msg.E("KEV is incomplete: {n} row|KEV is incomplete: {n} rows", "n", n)
	}
	// An odd date must not lose the vulnerability: what matters is that it is exploited, not since when.
	odd, tomorrow := 0, dates.Plus(time.Now().Format(time.DateOnly), 0, 0, 1)
	for i := range d.Vulnerabilities {
		v := &d.Vulnerabilities[i]
		if !cveOnly.MatchString(v.CveID) {
			return 0, msg.E("KEV changed its format: «{text}» is not a CVE", "text", texts.First(v.CveID, 30))
		}
		if v.DateAdded = dates.O(v.DateAdded, tomorrow, NoDate); v.DateAdded == NoDate {
			odd++
		}
		v.DueDate = dates.O(v.DueDate, "", "")
	}
	if odd > n/20 {
		return 0, msg.E("KEV changed its format: {n} date makes no sense|KEV changed its format: {n} dates make no sense", "n", odd)
	}
	return n, b.Sources.Tx(ctx, func(tx *sql.Tx) error {
		fresh := make(map[string]bool, n)
		for _, v := range d.Vulnerabilities {
			fresh[v.CveID] = true
		}
		before, err := vault.Read(ctx, tx, "SELECT cve FROM kev", scanText)
		if err != nil {
			return err
		}
		missing := 0
		for _, c := range before {
			if !fresh[c] {
				missing++
			}
		}
		// CISA hardly ever withdraws a vulnerability, and adds a few every week.
		added := len(fresh) - len(before) + missing
		if err := together(halt(ctx, missing, len(before), 10, 0.01,
			msg.T("{n} of {total} vulnerabilities would disappear", "n", missing, "total", len(before))),
			halt(ctx, added, len(before), 200, 0.25,
				msg.T("{n} vulnerabilities would appear at once, where there were {total}", "n", added, "total", len(before)))); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM kev"); err != nil {
			return err
		}
		err = insert(ctx, tx, "INSERT INTO kev VALUES(?,?,?,?,?,?)", func(put func(...any) error) error {
			for _, v := range d.Vulnerabilities {
				if err := put(v.CveID, v.DateAdded, v.KnownRansomwareCampaignUse, v.RequiredAction,
					v.VulnerabilityName, v.DueDate); err != nil {
					return err
				}
			}
			return nil
		})
		return errors.Join(err, vault.Stamp(ctx, tx, "kev", d.CatalogVersion))
	})
}

func LoadEPSS(ctx context.Context, b *vault.Vault, raw []byte) (int, error) {
	z, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	text := bufio.NewReader(io.LimitReader(z, maxDownload))
	date := "?"
	start, _ := text.Peek(200) // if it cannot be read, the CSV fails below
	heading, _, _ := strings.Cut(string(start), "\n")
	if _, f, has := strings.Cut(heading, "score_date:"); has && len(f) >= 10 {
		date = dates.O(f[:10], "", "?")
	}
	l := csv.NewReader(text)
	l.Comment = '#'
	rows, err := l.ReadAll()
	if err != nil {
		return 0, err
	}
	if len(rows) < 100_000 {
		return 0, msg.E("EPSS is incomplete: {n} row|EPSS is incomplete: {n} rows", "n", len(rows))
	}
	if strings.Join(rows[0], ",") != "cve,epss,percentile" {
		return 0, msg.E("EPSS changed its format: {text}", "text", strings.Join(rows[0], ","))
	}
	rows = rows[1:]
	return len(rows), b.Sources.Tx(ctx, func(tx *sql.Tx) error {
		var before, high, now int
		if err := tx.QueryRowContext(ctx, "SELECT count(*), coalesce(sum(epss>=0.1), 0) FROM epss").Scan(&before, &high); err != nil {
			return err
		}
		for _, f := range rows {
			if e, err := strconv.ParseFloat(f[1], 64); err == nil && e >= 0.1 {
				now++
			}
		}
		missing, changing := before-len(rows), max(high-now, now-high)
		if err := together(halt(ctx, missing, before, 1000, 0.05,
			msg.T("{n} of {total} vulnerabilities would disappear", "n", missing, "total", before)),
			halt(ctx, changing, high, 500, 0.5,
				msg.T("{n} of the {total} vulnerabilities with a high probability would change at once", "n", changing, "total", high))); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM epss"); err != nil {
			return err
		}
		err := insert(ctx, tx, "INSERT INTO epss VALUES(?,?,?)", func(put func(...any) error) error {
			for _, f := range rows {
				e, err1 := strconv.ParseFloat(f[1], 64)
				p, err2 := strconv.ParseFloat(f[2], 64)
				if err := errors.Join(err1, err2); err != nil {
					return err
				}
				if !(e >= 0 && e <= 1 && p >= 0 && p <= 1) || !cveOnly.MatchString(f[0]) { // this also catches NaN
					return msg.E("EPSS has an impossible value in {text}", "text", texts.First(f[0], 30))
				}
				if err := put(f[0], e, p); err != nil {
					return err
				}
			}
			return nil
		})
		return errors.Join(err, vault.Stamp(ctx, tx, "epss", date))
	})
}

// LoadSupport stores the whole endoflife.date list.
func LoadSupport(ctx context.Context, b *vault.Vault, raw []byte) (int, error) {
	var d struct {
		Result []struct {
			Name, Label string
			Identifiers []struct{ ID, Type string }
			Releases    []struct {
				Name    string
				EolFrom string
				IsEol   bool
				Latest  struct{ Name string }
			}
		}
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return 0, err
	}
	if len(d.Result) < 200 {
		return 0, msg.E("the support list is incomplete: {n} product|the support list is incomplete: {n} products", "n", len(d.Result))
	}
	return len(d.Result), b.Sources.Tx(ctx, func(tx *sql.Tx) error {
		before, err := count(ctx, tx, "SELECT count(DISTINCT product) FROM support")
		if err != nil {
			return err
		}
		missing := before - len(d.Result)
		if err := halt(ctx, missing, before, 10, 0.1,
			msg.T("{n} of {total} products would disappear", "n", missing, "total", before)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM support; DELETE FROM known"); err != nil {
			return err
		}
		err = insert(ctx, tx, "INSERT INTO support VALUES(?,?,?,?,?)", func(put func(...any) error) error {
			for _, p := range d.Result {
				for _, r := range p.Releases {
					if err := put(p.Name, r.Name, dates.O(r.EolFrom, "", ""), r.IsEol, r.Latest.Name); err != nil {
						return err
					}
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		err = insert(ctx, tx, "INSERT INTO known VALUES(?,?,?,?)", func(put func(...any) error) error {
			for _, p := range d.Result {
				for _, i := range p.Identifiers {
					if kind, value := identifier(i.Type, i.ID); value != "" {
						if err := put(p.Name, p.Label, kind, value); err != nil {
							return err
						}
					}
				}
			}
			return nil
		})
		return errors.Join(err, vault.Stamp(ctx, tx, "eol", strconv.Itoa(len(d.Result))))
	})
}

// identifier keeps, of the ones endoflife.date gives, the NVD names and the Docker images. The value
// of the others is empty.
func identifier(kind, id string) (string, string) {
	if kind == "cpe" {
		if x := cpeFields(id); len(x) >= 3 {
			return kind, strings.Join(x[:3], ":")
		}
	} else if x, ok := strings.CutPrefix(id, "pkg:docker/"); ok && kind == "purl" {
		return "docker", strings.TrimPrefix(x, "library/")
	}
	return kind, ""
}

// cpeFields splits an NVD name in either form: cpe:2.3:a:traefik:traefik or cpe:/a:traefik:traefik.
func cpeFields(cpe string) []string {
	return strings.Split(strings.TrimPrefix(strings.TrimPrefix(cpe, "cpe:2.3:"), "cpe:/"), ":")
}

// Request says what needs downloading.
type Request struct {
	Distros  [][2]string // {"ubuntu", "24.04"}
	Force    bool        // even if it is not due yet
	Accept   []string    // fingerprints of files whose sudden change a person has reviewed
	Notify   func(msg.M)
	Progress func(done, total int)
}

type task struct {
	key   string
	hours float64 // how often it is downloaded
	steps int
	do    func(ctx context.Context, step func(msg.M)) (int, error)
}

const (
	every   = 1.9 // two hours, with some slack so as not to miss a turn
	eachDay = 20
	weekly  = 7*24 - 4
)

func simple(key string, hours float64, do func(context.Context) (int, error)) task {
	return task{key, hours, 1, func(ctx context.Context, _ func(msg.M)) (int, error) { return do(ctx) }}
}

func download(id string, suffix string, load func(context.Context, []byte) (int, error)) func(context.Context) (int, error) {
	return func(ctx context.Context) (int, error) {
		dir := address(ctx, id) + suffix
		raw, err := bring(ctx, dir)
		if err != nil {
			return 0, err
		}
		n, err := load(reviewing(ctx, dir), raw)
		if err == nil {
			used(ctx, dir, n)
		}
		return n, err
	}
}

func (p Request) tasks(b *vault.Vault) []task {
	ts := []task{
		simple("kev", every, download("kev", "", func(ctx context.Context, c []byte) (int, error) { return LoadKEV(ctx, b, c) })),
		simple("epss", eachDay, download("epss", "", func(ctx context.Context, c []byte) (int, error) { return LoadEPSS(ctx, b, c) })),
		simple("eol", weekly, download("eol", "", func(ctx context.Context, c []byte) (int, error) { return LoadSupport(ctx, b, c) })),
	}
	ts = append(ts, packageTasks(b, p.Distros)...)
	return append(ts, task{"nvd", every, len(years()) + 1, func(ctx context.Context, step func(msg.M)) (int, error) {
		return updateNVD(ctx, b, step)
	}}, simple("index", weekly, func(ctx context.Context) (int, error) { return countProducts(ctx, b) }))
}

// due tells whether it has to be downloaded now.
func (t task) due(ctx context.Context, b *vault.Vault, force bool) (bool, error) {
	c, id := fromContext(ctx), madeBy(t.key)
	if c.settings[id].Disabled {
		return false, nil
	}
	// What was halted waits for its turn: it is not downloaded again and again.
	waiting := false
	for _, r := range c.held {
		if r.task != t.key {
			continue
		}
		if slices.Contains(c.accept, r.fingerprint) {
			return true, nil
		}
		h, err := time.Parse(time.RFC3339, r.time)
		waiting = waiting || err == nil && time.Since(h).Hours() < t.hours && strings.HasPrefix(r.address, address(ctx, id))
	}
	if force || waiting {
		return force, nil
	}
	var at float64
	err := b.QueryRowContext(ctx, "SELECT time FROM meta WHERE key=?", t.key).Scan(&at)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	return time.Since(time.UnixMilli(int64(at*1000))).Hours() >= t.hours, nil
}

// announce says what is starting: some lists take minutes.
func announce(key string, customs []Custom) msg.M {
	if key == "index" {
		return msg.T("Now: preparing the list of products.")
	}
	id := madeBy(key)
	name, has := map[string]string{"kev": "KEV", "epss": "EPSS", "nvd": "NVD", "eol": "endoflife.date", "ubuntu": "Ubuntu", "debian": "Debian", "microsoft": "Microsoft"}[id]
	if !has {
		name = id
		for _, c := range customs {
			if id == "custom:"+strconv.FormatInt(c.ID, 10) {
				name = c.Name
			}
		}
	}
	return msg.T("Now: {source}.", "source", name)
}

// Update downloads what is due. One source being down does not stop the others.
func Update(ctx context.Context, b *vault.Vault, p Request) (errs []msg.M, err error) {
	settings, err := ReadSettings(ctx, b)
	if err != nil {
		return nil, err
	}
	c := &control{settings: settings, accept: p.Accept}
	ctx = context.WithValue(ctx, controlKey{}, c)
	for _, o := range Officials {
		if settings[o.ID].Disabled {
			// In case it was turned off while downloading.
			keys, err := marksOf(ctx, b, o.ID)
			if err == nil && len(keys) > 0 {
				err = Remove(ctx, b, o.ID)
			}
			if err != nil {
				return nil, err
			}
		}
	}
	ps, err := Customs(ctx, b)
	if err != nil {
		return nil, err
	}
	if c.held, err = readHeld(ctx, b); err != nil {
		return nil, err
	}
	var missing []task
	total := 0
	for _, t := range append(p.tasks(b), customTasks(b, ps)...) {
		due, err := t.due(ctx, b, p.Force)
		if err != nil {
			return nil, err
		}
		if due {
			missing = append(missing, t)
			total += t.steps
		}
	}
	base, tried, unreachable := 0, 0, 0
	for _, t := range missing {
		if t.key == "index" {
			// With half of NVD, the index would be incomplete and taken as good for a week.
			n, err := count(ctx, b, "SELECT count(*) FROM meta WHERE key='nvd'")
			if err != nil {
				return errs, err
			}
			if n == 0 {
				continue
			}
		} else {
			tried++
		}
		done := base
		p.Progress(done, total)
		c.start(madeBy(t.key), t.key)
		p.Notify(announce(t.key, ps))
		n, err := t.do(ctx, func(l msg.M) {
			done = min(done+1, base+t.steps)
			p.Notify(l)
			p.Progress(done, total)
		})
		if ctx.Err() != nil {
			return errs, ctx.Err()
		}
		base += t.steps
		c.offline.Store(errors.Is(err, ErrOffline))
		if c.offline.Load() {
			unreachable++
		}
		if t.key != "index" {
			if err := record(ctx, b, c, err); err != nil {
				return errs, err
			}
		}
		if err != nil {
			failure := msg.T("{what}: {err}", "what", t.key, "err", describe(err))
			errs = append(errs, failure)
			p.Notify(msg.T("ERROR {err}", "err", failure))
			continue
		}
		p.Notify(msg.T("{source}: {n} record|{source}: {n} records", "source", t.key, "n", n))
	}
	p.Progress(total, total)
	if unreachable > 1 && unreachable == tried {
		errs = []msg.M{NoInternet}
	}
	return errs, nil
}
