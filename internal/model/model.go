// Package model is what each person enters: inventory, decisions and hosts.
package model

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/dates"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/texts"
	"github.com/vcarulla/sugaar/internal/vault"
)

type Row struct {
	ID          int64  `json:"id"`
	Product     string `json:"product"`
	Version     string `json:"version"`
	Component   string `json:"component"`
	Environment string `json:"environment"`
	Exposure    string `json:"exposure"`
	Seen        string `json:"seen"`
	Note        string `json:"note"`
	Origin      string `json:"origin"`
	Locked      string `json:"locked"` // fields read by the connected host, separated by spaces: they are not edited by hand
}

// Respect checks that an edit does not touch what the host reads: the next reading would overwrite it.
func (f *Row) Respect(before Row) error {
	f.Origin, f.Locked = before.Origin, before.Locked
	field := map[string][2]string{"product": {f.Product, before.Product}, "version": {f.Version, before.Version},
		"component": {f.Component, before.Component}, "seen": {f.Seen, before.Seen}}
	for _, c := range strings.Fields(f.Locked) {
		if field[c][0] != field[c][1] {
			return msg.E("Sugaar reads that from the host: it cannot be changed by hand.")
		}
	}
	return nil
}

type Decision struct {
	ID        int64  `json:"id"`
	CVE       string `json:"cve"`
	Component string `json:"component"`
	State     string `json:"state"`
	Reason    string `json:"reason"`
	Date      string `json:"date"`
	Expires   string `json:"expires"`
	View      string `json:"view"` // a View in JSON; it is text so that whole decisions can be compared
}

// View is what was known about the vulnerability when deciding. Anything missing here brings it back.
type View struct {
	Exploited bool     `json:"exploited"`
	Exposed   []string `json:"exposed"` // where it was exposed to the internet: «product|host»
}

// Knew reads the View. Empty or unreadable: there is no record that anything was known.
func (d Decision) Knew() (v View) {
	_ = json.Unmarshal([]byte(d.View), &v)
	return v
}

// Covers tells whether the decision is still in force and already took into account all that is known now.
func (d Decision) Covers(now View, today string) bool {
	v := d.Knew()
	return (d.Expires == "" || d.Expires >= today) && (v.Exploited || !now.Exploited) &&
		!slices.ContainsFunc(now.Exposed, func(x string) bool { return !slices.Contains(v.Exposed, x) })
}

type Card struct {
	Owner       string `json:"owner"`
	Importance  string `json:"importance"`
	Note        string `json:"note"`
	Environment string `json:"environment"` // inherited by its products, except those with their own
}

type Kernel struct {
	Runs    string `json:"runs"`
	Source  string `json:"source"`
	Version string `json:"version"`
}

type Loose struct {
	Version  string   `json:"version"`
	Binaries []string `json:"binaries"`
}

// Place is a system with packages: a host or a Proxmox container.
type Place struct {
	Distro   string            `json:"distro"`
	Version  string            `json:"version"`
	Origin   string            `json:"origin"`
	Seen     string            `json:"seen"`
	Packages map[string]string `json:"packages"`
	Loose    map[string]Loose  `json:"loose"`
	Added    []string          `json:"added"`
	Kernel   *Kernel           `json:"kernel"`
	Kernels  []string          `json:"kernels"`
	Reboot   bool              `json:"reboot"`
	Reason   msg.M             `json:"reason"` // why it needs a reboot
	Auto     bool              `json:"auto"`
	Lists    int64             `json:"lists"`
	Name     string            `json:"name"`  // "Windows 11 Pro 24H2"
	Cycle    string            `json:"cycle"` // name in endoflife.date, if the version does not give it
}

// Base is the system inside a container.
type Base struct {
	Origin  string `json:"origin"`
	Base    string `json:"base"`
	Version string `json:"version"`
}

// All is everything that was entered, ready to be matched.
type All struct {
	Inventory []Row
	Decisions []Decision
	Cards     map[string]Card
	Places    map[string]Place
	Bases     []Base
}

func Read(ctx context.Context, q vault.Querier) (t All, err error) {
	t.Inventory, err = vault.Read(ctx, q, `SELECT id, product, version, component, environment, exposure, seen, note, origin,
		CASE WHEN EXISTS(SELECT 1 FROM agent a WHERE a.host=substr(origin, 1, instr(origin, '/')-1)) THEN locked ELSE '' END
		FROM inventory ORDER BY id`, func(r *sql.Rows, f *Row) error {
		return r.Scan(&f.ID, &f.Product, &f.Version, &f.Component, &f.Environment, &f.Exposure, &f.Seen, &f.Note, &f.Origin, &f.Locked)
	})
	if err != nil {
		return t, err
	}
	t.Decisions, err = vault.Read(ctx, q, "SELECT * FROM decision ORDER BY id", func(r *sql.Rows, d *Decision) error {
		return r.Scan(&d.ID, &d.CVE, &d.Component, &d.State, &d.Reason, &d.Date, &d.Expires, &d.View)
	})
	if err != nil {
		return t, err
	}
	t.Bases, err = vault.Read(ctx, q, "SELECT * FROM base ORDER BY origin", func(r *sql.Rows, b *Base) error {
		return r.Scan(&b.Origin, &b.Base, &b.Version)
	})
	if err != nil {
		return t, err
	}
	t.Cards, t.Places = map[string]Card{}, map[string]Place{}
	_, err = vault.Read(ctx, q, "SELECT name, owner, importance, note, environment FROM host", func(r *sql.Rows, _ *struct{}) error {
		var n string
		var f Card
		if err := r.Scan(&n, &f.Owner, &f.Importance, &f.Note, &f.Environment); err != nil {
			return err
		}
		t.Cards[n] = f
		return nil
	})
	if err != nil {
		return t, err
	}
	_, err = vault.Read(ctx, q, "SELECT * FROM place", func(r *sql.Rows, _ *struct{}) error {
		var n, raw string
		var l Place
		if err := r.Scan(&n, &raw); err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			return fmt.Errorf("%s: %w", n, err)
		}
		t.Places[n] = l
		return nil
	})
	return t, err
}

// EnvironmentOf a row: its own or, if it has none, its host's.
func (t All) EnvironmentOf(f Row, host string) string {
	return cmp.Or(f.Environment, t.Cards[host].Environment)
}

// SetEnvironment sets a host's environment. Its products now inherit it.
func SetEnvironment(ctx context.Context, q vault.Querier, host, environment string) error {
	t, err := Read(ctx, q)
	if err != nil {
		return err
	}
	f, has := t.Cards[host]
	if !has {
		f.Importance = "medium"
	}
	if has && f.Environment == environment {
		return nil
	}
	f.Environment = environment
	if err := errors.Join(f.Clean(), f.Save(ctx, q, host)); err != nil {
		return err
	}
	hosts := t.Hosts()
	for _, x := range t.Inventory {
		if x.Environment != "" && HostOf(x, hosts) == host {
			x.Environment = ""
			if err := x.Save(ctx, q); err != nil {
				return err
			}
		}
	}
	return nil
}

// Hosts are the known ones: those with a card.
func (t All) Hosts() []string {
	// Longest first: "db" must not take what belongs to "db new".
	return slices.SortedFunc(maps.Keys(t.Cards), func(a, b string) int {
		return cmp.Or(len(b)-len(a), strings.Compare(a, b))
	})
}

// HostOf tells which host a row belongs to: by its origin or by how its component starts.
func HostOf(f Row, hosts []string) string {
	if f.Origin != "" {
		return HostFromOrigin(f.Origin)
	}
	for _, e := range hosts {
		if f.Component == e || strings.HasPrefix(f.Component, e+" ") {
			return e
		}
	}
	return f.Component
}

// HostFromOrigin is the part of an origin before the first slash.
func HostFromOrigin(origin string) string {
	e, _, _ := strings.Cut(origin, "/")
	return e
}

var (
	versionShape = regexp.MustCompile(`^(\d|[A-Za-z][A-Za-z _.-]{0,30}\d)`)
	cveShape     = regexp.MustCompile(`^CVE-\d{4}-\d{4,19}$`)
)

// Clean removes extra spaces and validates.
func (f *Row) Clean() error {
	if err := clean(field{msg.T("product"), &f.Product, texts.Product}, field{msg.T("version"), &f.Version, texts.Version},
		field{msg.T("host"), &f.Component, texts.Host}, field{msg.T("environment"), &f.Environment, texts.Environment}, field{msg.T("exposure"), &f.Exposure, 20},
		field{msg.T("date"), &f.Seen, 10}, field{msg.T("note"), &f.Note, texts.Note}, field{msg.T("origin"), &f.Origin, texts.Origin}); err != nil {
		return err
	}
	f.Version = strings.TrimRight(f.Version, ".,; ") // a stray dot from copying it
	if !catalog.Valid(f.Product) {
		return msg.E("The product is missing.")
	}
	if f.Version != "?" && !versionShape.MatchString(f.Version) {
		return msg.E("The version must contain a number, like 2.4.62 or X14.3, or be «?».")
	}
	if f.Component == "" {
		return msg.E("The host is missing.")
	}
	if !slices.Contains([]string{"internet", "internal", "unknown"}, f.Exposure) {
		return msg.E("The exposure must be internet, internal or unknown.")
	}
	return date(f.Seen)
}

func (d *Decision) Clean() error {
	if err := clean(field{msg.T("CVE"), &d.CVE, 28}, field{msg.T("host"), &d.Component, texts.Host}, field{msg.T("decision"), &d.State, 20},
		field{msg.T("reason"), &d.Reason, texts.Reason}, field{msg.T("date"), &d.Date, 10}, field{msg.T("expiry"), &d.Expires, 10}); err != nil {
		return err
	}
	if !cveShape.MatchString(d.CVE) {
		return msg.E("The CVE does not have a valid format.")
	}
	if d.Component == "" || d.Reason == "" {
		return msg.E("The host or the reason is missing.")
	}
	if !slices.Contains([]string{"mitigated", "not_applicable", "accepted"}, d.State) {
		return msg.E("The decision is not valid.")
	}
	if err := date(d.Date); err != nil {
		return err
	}
	if d.Expires == "" && d.State != "not_applicable" {
		return msg.E("The expiry date is missing: what is mitigated or accepted gets reviewed again.")
	}
	if d.Expires != "" {
		if err := date(d.Expires); err != nil {
			return err
		}
		if d.Expires < d.Date {
			return msg.E("The expiry date cannot be before the decision.")
		}
	}
	if d.View != "" {
		var v View
		if len(d.View) > 100_000 || json.Unmarshal([]byte(d.View), &v) != nil {
			return msg.E("The request is not valid.")
		}
		canonical, err := json.Marshal(v)
		if err != nil {
			return err
		}
		d.View = string(canonical)
	}
	return nil
}

func (f *Card) Clean() error {
	if err := clean(field{msg.T("owner"), &f.Owner, texts.Owner}, field{msg.T("environment"), &f.Environment, texts.Environment},
		field{msg.T("note"), &f.Note, texts.HostNote}); err != nil {
		return err
	}
	if !slices.Contains([]string{"high", "medium", "low"}, f.Importance) {
		return msg.E("The importance is not valid.")
	}
	return nil
}

type field struct {
	name    msg.M
	value   *string
	maximum int
}

func clean(cs ...field) error {
	for _, c := range cs {
		*c.value = texts.Clean(*c.value)
		if err := texts.Measure(c.name, *c.value, c.maximum); err != nil {
			return err
		}
	}
	return nil
}

func date(s string) error {
	if !dates.Valid(s) {
		return msg.E("The date does not exist or is not written as year-month-day.")
	}
	return nil
}

// Maximum years between today and what is entered.
const (
	YearsSeen          = 10 // into the past: further back is a typing mistake
	YearsDecide        = 10
	YearsExpiry        = 1 // an accepted or mitigated risk is looked at again at least once a year
	YearsNotApplicable = 5
)

// Dates checks the ones that must make sense today. What did not change is left alone: it may be old.
func (f *Row) Dates(before Row, today string) error {
	switch {
	case f.Seen == before.Seen:
		return nil
	case f.Seen > today:
		return msg.E("The date you checked the version cannot be in the future.")
	case f.Seen < dates.Plus(today, -YearsSeen, 0, 0):
		return msg.E("The date you checked the version cannot be more than {years} years ago.", "years", YearsSeen)
	}
	return nil
}

func (d *Decision) Dates(before Decision, today string) error {
	if d.Date != before.Date {
		year, _ := strconv.Atoi(d.CVE[4:8])
		switch {
		case d.Date > today:
			return msg.E("The date of the decision cannot be in the future.")
		case d.Date < dates.Plus(today, -YearsDecide, 0, 0):
			return msg.E("The date of the decision cannot be more than {years} years ago.", "years", YearsDecide)
		case d.Date < fmt.Sprintf("%04d-01-01", year-1): // late in the year they already carry the next year's number
			return msg.E("The date of the decision is before the vulnerability.")
		}
	}
	if d.Expires == "" || d.Expires == before.Expires && d.State == before.State {
		return nil
	}
	years := YearsExpiry
	if d.State == "not_applicable" {
		years = YearsNotApplicable
	}
	if d.Expires <= today {
		return msg.E("The expiry date must be after today.")
	}
	if d.Expires > dates.Plus(today, years, 0, 0) {
		if years == 1 {
			return msg.E("The expiry date can be at most one year from now: the risk gets reviewed again.")
		}
		return msg.E("The expiry date can be at most {years} years from now.", "years", years)
	}
	return nil
}

// Today in local time, as year-month-day.
func Today() string { return time.Now().Format(time.DateOnly) }

func (f Row) Save(ctx context.Context, q vault.Querier) error {
	fields := []any{f.Product, f.Version, f.Component, f.Environment, f.Exposure, f.Seen, f.Note, f.Origin, f.Locked}
	if f.ID == 0 {
		_, err := q.ExecContext(ctx, `INSERT INTO inventory(product, version, component, environment,
			exposure, seen, note, origin, locked) VALUES(?,?,?,?,?,?,?,?,?)`, fields...)
		return err
	}
	return one(q.ExecContext(ctx, `UPDATE inventory SET product=?, version=?, component=?, environment=?,
		exposure=?, seen=?, note=?, origin=?, locked=? WHERE id=?`, append(fields, f.ID)...))
}

func (d Decision) Save(ctx context.Context, q vault.Querier) error {
	fields := []any{d.CVE, d.Component, d.State, d.Reason, d.Date, d.Expires, d.View}
	if d.ID == 0 {
		_, err := q.ExecContext(ctx, `INSERT INTO decision(cve, component, state, reason, date, expires, view)
			VALUES(?,?,?,?,?,?,?)`, fields...)
		return err
	}
	return one(q.ExecContext(ctx, `UPDATE decision SET cve=?, component=?, state=?, reason=?, date=?,
		expires=?, view=? WHERE id=?`, append(fields, d.ID)...))
}

func (f Card) Save(ctx context.Context, q vault.Querier, host string) error {
	_, err := q.ExecContext(ctx, "INSERT OR REPLACE INTO host(name, owner, importance, note, environment) VALUES(?,?,?,?,?)",
		host, f.Owner, f.Importance, f.Note, f.Environment)
	return err
}

func (l Place) Save(ctx context.Context, q vault.Querier, name string) error {
	raw, err := json.Marshal(l)
	if err != nil {
		return err
	}
	_, err = q.ExecContext(ctx, "INSERT OR REPLACE INTO place VALUES(?,?)", name, string(raw))
	return err
}

// ErrChange says that someone else touched the row while it was being edited.
var ErrChange = msg.E("This changed while you were editing it. Reload and try again.")

func one(r sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil || n != 1 {
		return errors.Join(err, ErrChange)
	}
	return nil
}
