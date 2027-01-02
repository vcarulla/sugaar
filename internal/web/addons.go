package web

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/i18n"
	"github.com/vcarulla/sugaar/internal/match"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/report"
	"github.com/vcarulla/sugaar/internal/vault"
)

// Addon is something optional. Sugaar does not know what it does, and works the same without it: until
// someone adds it in the settings nothing of it runs, and removing it deletes all it kept.
type Addon interface {
	// About gives its identifier, which is also its folder, its name and what it is for.
	About() (id string, name, what msg.M)
	// Page is the script with its part of the settings. It is only loaded if the add-on was added.
	Page() []byte
	// State is what its page needs. It never carries secrets.
	State(k *Keep) (any, error)
	// Do answers its page. With a nil answer, the page gets the whole state again.
	Do(h *AddonHost, action string, r *http.Request) (any, error)
	// Turn is called every minute.
	Turn(ctx context.Context, h *AddonHost, now time.Time) error
}

var makers []func() Addon

// Register is called by each add-on included in the program.
func Register(f func() Addon) { makers = append(makers, f) }

type addon struct {
	Addon
	sync.Mutex // one thing at a time in each add-on
	id         string
	name, what msg.M
}

func newAddons() []*addon {
	xs := []*addon{}
	for _, f := range makers {
		a := &addon{Addon: f()}
		a.id, a.name, a.what = a.About()
		xs = append(xs, a)
	}
	slices.SortFunc(xs, func(a, b *addon) int { return strings.Compare(a.id, b.id) })
	return xs
}

// AddonHost is all that Sugaar lends to an add-on.
type AddonHost struct {
	s        *Server
	id, user string
}

// Keep is the encrypted storage of one add-on. It cannot reach that of the others.
type Keep struct {
	ctx      context.Context
	q        vault.Querier
	id, user string
}

func (k *Keep) Get(key string, x any) error {
	var v string
	err := k.q.QueryRowContext(k.ctx, "SELECT value FROM addon WHERE name=? AND key=? AND key<>''", k.id, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	return json.Unmarshal([]byte(v), x)
}

func (k *Keep) Set(key string, x any) error {
	v, err := json.Marshal(x)
	if err != nil {
		return err
	}
	if key == "" {
		return errors.New("add-on: empty key")
	}
	// If it was removed in the meantime, nothing is left behind.
	_, err = k.q.ExecContext(k.ctx, "INSERT OR REPLACE INTO addon SELECT ?1, ?2, ?3 WHERE EXISTS (SELECT 1 FROM addon WHERE name=?1 AND key='')", k.id, key, string(v))
	return err
}

func (k *Keep) Delete(key string) error {
	_, err := k.q.ExecContext(k.ctx, "DELETE FROM addon WHERE name=? AND key=? AND key<>''", k.id, key)
	return err
}

// All gives what is kept under the keys that start like that, as JSON.
func (k *Keep) All(prefix string) (map[string]string, error) {
	out := map[string]string{}
	_, err := vault.Read(k.ctx, k.q, "SELECT key, value FROM addon WHERE name=?1 AND key<>'' AND substr(key, 1, length(?2))=?2", func(r *sql.Rows, _ *struct{}) error {
		var key, v string
		err := r.Scan(&key, &v)
		out[key] = v
		return err
	}, k.id, prefix)
	return out, err
}

// Log records in the history what the person did.
func (k *Keep) Log(action, detail msg.M) error {
	return vault.LogAction(k.ctx, k.q, k.user, action, detail)
}

func (h *AddonHost) Tx(ctx context.Context, f func(*Keep) error) error {
	return h.s.b.Tx(ctx, func(tx *sql.Tx) error { return f(&Keep{ctx, tx, h.id, h.user}) })
}

// Lookup gives the texts in a language, and whether it is in this installation.
func (h *AddonHost) Lookup(ctx context.Context, code string) (msg.Lookup, bool) {
	if code == i18n.Default {
		return nil, true
	}
	added, err := addedLanguages(ctx, h.s.b)
	l, has := added[code]
	if err != nil || !has {
		return nil, false
	}
	return l.Lookup(), true
}

// View is what an add-on can see: the same as the page.
type View struct {
	Findings []match.Finding // most urgent first; they are shared: do not change them
	Names    map[string]string
	Stamp    string // changes if the findings do
	Ready    bool   // the lists are here, and not halfway through a download
	Reports  []Report
	Odd      []Odd
	Lists    []ListProblem
}

// Report is when a connected host last did, and how often it should.
type Report struct {
	Host  string
	Seen  time.Time
	Every time.Duration
}

// Odd is something unusual in what a host reports.
type Odd struct {
	Host, Kind string
	What       msg.M
}

// ListProblem is a list halted, waiting for someone, or failing since then.
type ListProblem struct {
	Source string
	Halted bool
	Since  time.Time
}

func (h *AddonHost) Look(ctx context.Context) (*View, error) {
	if h.s.readTask().Active || !h.s.hasList(ctx) {
		return &View{}, nil
	}
	return look(ctx, h.s, func(tx *sql.Tx, p *picture) (*View, error) {
		v := &View{Ready: true, Findings: p.all, Names: p.names, Stamp: p.stamp}
		var err error
		if v.Reports, err = lastReports(ctx, tx); err != nil {
			return nil, err
		}
		odd, err := suspicions(ctx, tx)
		if err != nil {
			return nil, err
		}
		for _, x := range odd {
			v.Odd = append(v.Odd, Odd{x.Host, x.Kind, inWords[x.Kind]})
		}
		v.Lists, err = listProblems(ctx, tx)
		return v, err
	})
}

// lastReports of the connected hosts. This computer is not one: Sugaar reads it when it was told to.
func lastReports(ctx context.Context, q vault.Querier) ([]Report, error) {
	o, err := readOptions(ctx, q)
	if err != nil {
		return nil, err
	}
	as, err := report.Agents(ctx, q)
	out := []Report{}
	for _, a := range as {
		if seen, err := time.Parse(time.RFC3339, a.Seen); err == nil && !a.Local {
			out = append(out, Report{a.Host, seen, time.Duration(paceOf(a, o)) * time.Minute})
		}
	}
	return out, err
}

func listProblems(ctx context.Context, q vault.Querier) ([]ListProblem, error) {
	problems, err := feeds.Problems(ctx, q)
	if err != nil {
		return nil, err
	}
	out := []ListProblem{}
	for id, p := range problems {
		x := ListProblem{Source: id, Halted: p.Result == "halted"}
		var since sql.NullString
		if err := q.QueryRowContext(ctx, `SELECT min(time) FROM download WHERE source=?1 AND result='error'
			AND id>(SELECT coalesce(max(id), 0) FROM download WHERE source=?1 AND result<>'error')`, id).Scan(&since); err != nil {
			return nil, err
		}
		x.Since, _ = time.Parse(time.RFC3339, since.String)
		out = append(out, x)
	}
	slices.SortFunc(out, func(a, b ListProblem) int { return strings.Compare(a.Source, b.Source) })
	return out, nil
}

// added are the ones chosen in this installation.
func addedAddons(ctx context.Context, q vault.Querier) (map[string]bool, error) {
	out := map[string]bool{}
	_, err := vault.Read(ctx, q, "SELECT name FROM addon WHERE key=''", func(r *sql.Rows, _ *struct{}) error {
		var name string
		err := r.Scan(&name)
		out[name] = true
		return err
	})
	return out, err
}

func (s *Server) addonsState(ctx context.Context, q vault.Querier) ([]map[string]any, error) {
	out := []map[string]any{}
	added, err := addedAddons(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, a := range s.addons {
		x := map[string]any{"id": a.id, "name": a.name, "what": a.what, "added": added[a.id]}
		if added[a.id] {
			if x["data"], err = a.State(&Keep{ctx: ctx, q: q, id: a.id}); err != nil {
				return nil, err
			}
		}
		out = append(out, x)
	}
	return out, nil
}

func (s *Server) addon(id string) (*addon, error) {
	i := slices.IndexFunc(s.addons, func(a *addon) bool { return a.id == id })
	if i < 0 {
		return nil, msg.E("That add-on is not here.")
	}
	return s.addons[i], nil
}

// changeAddons adds one or removes it with everything it kept.
func (s *Server) changeAddons(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct{ Action, ID string }](r)
	if err != nil {
		return action, detail, err
	}
	a, err := s.addon(p.ID)
	if err != nil {
		return action, detail, err
	}
	var x sql.Result
	var already error
	switch p.Action {
	case "add":
		x, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO addon VALUES(?,'','')", a.id)
		action, already = msg.T("add-ons: added"), msg.E("That add-on was already added.")
	case "remove":
		x, err = tx.ExecContext(ctx, "DELETE FROM addon WHERE name=?", a.id)
		action, already = msg.T("add-ons: removed"), msg.E("That add-on was not added.")
	default:
		return action, detail, msg.E("Unknown action.")
	}
	if err != nil {
		return action, detail, err
	}
	if n, err := x.RowsAffected(); err != nil || n == 0 {
		return action, detail, cmp.Or(err, already)
	}
	return action, a.name, nil
}

// doAddon passes a request on, only to those that were added.
func (s *Server) doAddon(r *http.Request, user string) (any, error) {
	a, err := s.addon(r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	a.Lock()
	defer a.Unlock()
	added, err := addedAddons(r.Context(), s.b)
	if err != nil {
		return nil, err
	}
	if !added[a.id] {
		return nil, msg.E("That add-on was not added.")
	}
	return a.Do(&AddonHost{s, a.id, user}, r.PathValue("action"), r)
}

// RunAddons gives their turn to the ones that were added.
func (s *Server) RunAddons(ctx context.Context) {
	for len(s.addons) > 0 {
		s.TurnAddons(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

// TurnAddons gives them a single one.
func (s *Server) TurnAddons(ctx context.Context, now time.Time) {
	for _, a := range s.addons {
		func() {
			a.Lock()
			defer a.Unlock()
			// One that breaks must not take Sugaar with it.
			defer func() {
				if x := recover(); x != nil {
					slog.Error("add-on", "name", a.id, "panic", x)
				}
			}()
			added, err := addedAddons(ctx, s.b)
			if err == nil && added[a.id] {
				err = a.Turn(ctx, &AddonHost{s, a.id, a.id}, now)
			}
			if err != nil && ctx.Err() == nil {
				slog.Error("add-on", "name", a.id, "error", err)
			}
		}()
	}
}
