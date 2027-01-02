package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/channel"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/schedule"
	"github.com/vcarulla/sugaar/internal/texts"
	"github.com/vcarulla/sugaar/internal/vault"
)

// What this installation chose. It is saved as JSON; what is missing keeps its default.
type options struct {
	Updates      schedule.S `json:"updates"` // the public lists
	Review       schedule.S `json:"review"`  // this computer
	Idle         int        `json:"idle"`    // minutes without use before signing out
	Expiry       int        `json:"expiry"`  // months proposed for a decision
	Reports      int        `json:"reports"` // minutes between the reports of each host
	News         string     `json:"news"`    // which new versions of Sugaar are announced
	Environments []string   `json:"environments"`
}

const (
	optionsKey      = "options"
	updatedKey      = "updated_at" // last time the lists were checked and everything went well
	maxEnvironments = 50
	retryEvery      = 15 * time.Minute
	maxTries        = 4
)

var (
	idleChoices   = []int{15, 30, 60, 120, 240, 480}
	expiryChoices = []int{1, 3, 6, 12}
	rowChoices    = []int{5, 10, 20, 25, 50, 100, 0} // 0 is all
	periodChoices = []string{"30", "90", "365", "all"}
)

func readOptions(ctx context.Context, q vault.Querier) (options, error) {
	// The page shows these environments translated: they are texts of the program.
	auto := schedule.S{Mode: schedule.Auto, Week: []int{}, Times: []string{}}
	o := options{Updates: auto, Review: auto, Idle: int(idleDuration / time.Minute), Expiry: 6, Reports: channel.DefaultPace, News: newsImportant,
		Environments: []string{"Home", "Office", "Production", "Staging", "Test", "Development"}}
	v, err := setting(ctx, q, optionsKey)
	if err != nil || v == "" {
		return o, err
	}
	saved := o
	saved.Environments = nil // Unmarshal would write over the default ones
	if err := json.Unmarshal([]byte(v), &saved); err != nil {
		return o, err
	}
	if saved.Environments == nil {
		saved.Environments = o.Environments
	}
	return saved, nil
}

func (o options) save(ctx context.Context, q vault.Querier) error {
	b, err := json.Marshal(o)
	if err != nil {
		return err
	}
	return setSetting(ctx, q, optionsKey, string(b))
}

// changeOptions saves only what the request brings.
func (s *Server) changeOptions(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct {
		Updates, Review *schedule.S
		Idle, Expiry    *int
		Reports         *int
		News            *string
	}](r)
	if err != nil {
		return action, detail, err
	}
	o, err := readOptions(ctx, tx)
	if err != nil {
		return action, detail, err
	}
	what := []msg.M{}
	for _, x := range []struct {
		to    *schedule.S
		field *schedule.S
		name  msg.M
	}{{p.Updates, &o.Updates, msg.T("public lists")}, {p.Review, &o.Review, msg.T("check of this computer")}} {
		if x.to == nil {
			continue
		}
		if err := x.to.Check(time.Now()); err != nil {
			return action, detail, err
		}
		if x.field == &o.Updates && x.to.Mode == schedule.Hours && x.to.Every < 2 {
			return action, detail, msg.E("The lists can be checked every two hours at most: choose 2 or more.")
		}
		if !x.to.Same(*x.field) {
			*x.field = *x.to
			what = append(what, msg.T("{what}: {value}", "what", x.name, "value", x.to.Describe()))
		}
	}
	if p.Idle != nil && *p.Idle != o.Idle {
		if !slices.Contains(idleChoices, *p.Idle) {
			return action, detail, errInvalid
		}
		o.Idle = *p.Idle
		what = append(what, msg.T("sign out after {n} minute without use|sign out after {n} minutes without use", "n", o.Idle))
	}
	if p.Expiry != nil && *p.Expiry != o.Expiry {
		if !slices.Contains(expiryChoices, *p.Expiry) {
			return action, detail, errInvalid
		}
		o.Expiry = *p.Expiry
		what = append(what, msg.T("decisions expire after {n} month|decisions expire after {n} months", "n", o.Expiry))
	}
	if p.Reports != nil && *p.Reports != o.Reports {
		if !slices.Contains(channel.Paces, *p.Reports) {
			return action, detail, errInvalid
		}
		o.Reports = *p.Reports
		what = append(what, msg.T("{what}: {value}", "what", msg.T("check of the hosts"), "value", paceText(o.Reports)))
	}
	if p.News != nil && *p.News != o.News {
		name, has := newsChoices[*p.News]
		if !has {
			return action, detail, errInvalid
		}
		o.News = *p.News
		what = append(what, msg.T("{what}: {value}", "what", msg.T("new versions of Sugaar"), "value", name))
	}
	if len(what) == 0 {
		return action, detail, nil
	}
	return msg.T("settings: changed"), msg.Join("; ", what...), o.save(ctx, tx)
}

// changeEnvironments edits the list offered when choosing one. What is in use is never left behind:
// renaming changes it everywhere, and removing asks what to put instead.
func changeEnvironments(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct {
		Action, Name, To string
		Replace          bool
		Order            []string
	}](r)
	if err != nil {
		return action, detail, err
	}
	o, err := readOptions(ctx, tx)
	if err != nil {
		return action, detail, err
	}
	used, err := usedEnvironments(ctx, tx)
	if err != nil {
		return action, detail, err
	}
	xs := o.Environments
	find := func(name string) int {
		return slices.IndexFunc(xs, func(x string) bool { return strings.EqualFold(x, name) })
	}
	fresh := func(name string, but int) (string, error) {
		name = texts.Clean(name)
		if name == "" {
			return "", msg.E("Write a name.")
		}
		if err := texts.Measure(msg.T("environment"), name, texts.Environment); err != nil {
			return "", err
		}
		if i := find(name); i >= 0 && i != but {
			return "", msg.E("There is already an environment with that name.")
		}
		return name, nil
	}
	_, inUse := used[p.Name]
	i := slices.Index(xs, p.Name)
	switch p.Action {
	case "add":
		if len(xs) >= maxEnvironments {
			return action, detail, msg.E("There can be at most {max} environments.", "max", maxEnvironments)
		}
		name, err := fresh(p.Name, -1)
		if err != nil {
			return action, detail, err
		}
		o.Environments = append(xs, name)
		return msg.T("environments: added"), msg.Text(name), o.save(ctx, tx)
	case "rename":
		if i < 0 {
			return action, detail, model.ErrChange
		}
		name, err := fresh(p.To, i)
		if err != nil || name == p.Name {
			return action, detail, err
		}
		// Another one, typed by hand, may already be called that: they would become the same.
		for x := range used {
			if x != p.Name && strings.EqualFold(x, name) {
				return action, detail, msg.E("There is already an environment with that name.")
			}
		}
		xs[i] = name
		return msg.T("environments: renamed"), msg.T("from {old} to {new}", "old", p.Name, "new", name),
			errors.Join(replaceEnvironment(ctx, tx, p.Name, name), o.save(ctx, tx))
	case "remove":
		if i < 0 && !inUse {
			return action, detail, model.ErrChange
		}
		if inUse && !p.Replace {
			return action, detail, msg.E("It is in use: choose what to put instead.")
		}
		if p.To != "" && (p.To == p.Name || !slices.Contains(xs, p.To)) {
			return action, detail, errInvalid
		}
		if i >= 0 {
			o.Environments = slices.Delete(xs, i, i+1)
		}
		detail = msg.Text(p.Name)
		if inUse {
			if detail = msg.T("{name}, replaced by {other}", "name", p.Name, "other", p.To); p.To == "" {
				detail = msg.T("{name}, left without an environment", "name", p.Name)
			}
		}
		return msg.T("environments: removed"), detail, errors.Join(replaceEnvironment(ctx, tx, p.Name, p.To), o.save(ctx, tx))
	case "order":
		a, b := slices.Sorted(slices.Values(xs)), slices.Sorted(slices.Values(p.Order))
		if !slices.Equal(a, b) {
			return action, detail, model.ErrChange
		}
		if slices.Equal(xs, p.Order) {
			return action, detail, nil
		}
		o.Environments = p.Order
		return msg.T("environments: sorted"), msg.Text(strings.Join(p.Order, ", ")), o.save(ctx, tx)
	}
	return action, detail, msg.E("Unknown action.")
}

var withEnvironment = []string{"host", "inventory", "invitation"}

func replaceEnvironment(ctx context.Context, tx *sql.Tx, from, to string) error {
	for _, table := range withEnvironment {
		if _, err := tx.ExecContext(ctx, "UPDATE "+table+" SET environment=? WHERE environment=?", to, from); err != nil {
			return err
		}
	}
	return nil
}

type usage struct {
	Hosts    int `json:"hosts"`
	Products int `json:"products"` // those with their own, not inherited
}

func usedEnvironments(ctx context.Context, q vault.Querier) (map[string]usage, error) {
	out := map[string]usage{}
	_, err := vault.Read(ctx, q, `SELECT environment, sum(hosts), sum(products) FROM (
		SELECT environment, 1 hosts, 0 products FROM host UNION ALL SELECT environment, 0, 1 FROM inventory
		UNION ALL SELECT environment, 0, 0 FROM invitation) WHERE environment<>'' GROUP BY 1`, func(r *sql.Rows, _ *struct{}) error {
		var name string
		var u usage
		err := r.Scan(&name, &u.Hosts, &u.Products)
		out[name] = u
		return err
	})
	return out, err
}

// view is what each person chose to see: rows at a time (0 is all) and days in the chart.
type view struct {
	Summary  int    `json:"summary"`  // what to update
	Findings int    `json:"findings"` // vulnerabilities per page
	Tables   int    `json:"tables"`   // the other lists
	Period   string `json:"period"`
	Theme    string `json:"theme"`   // auto follows the system
	Picture  bool   `json:"picture"` // the landscape behind the page
}

var themes = []string{"auto", "light", "dark"}

func readView(saved string) view {
	v := view{Summary: 10, Findings: 50, Tables: 100, Period: "90", Theme: "auto", Picture: true}
	_ = json.Unmarshal([]byte(saved), &v) // empty: nothing chosen yet
	return v
}

func (s *Server) changeView(r *http.Request, user string) error {
	v, err := ReadBody[view](r)
	if err != nil {
		return err
	}
	for _, n := range []int{v.Summary, v.Findings, v.Tables} {
		if !slices.Contains(rowChoices, n) {
			return errInvalid
		}
	}
	if !slices.Contains(periodChoices, v.Period) || !slices.Contains(themes, v.Theme) {
		return errInvalid
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.b.ExecContext(r.Context(), "UPDATE user SET view=? WHERE name=?", string(b), user)
	return err
}

func (s *Server) settingsState(ctx context.Context, q vault.Querier) (map[string]any, error) {
	o, err := readOptions(ctx, q)
	if err != nil {
		return nil, err
	}
	used, err := usedEnvironments(ctx, q)
	if err != nil {
		return nil, err
	}
	updated, err := lastUpdate(ctx, q)
	if err != nil {
		return nil, err
	}
	_, seen, _, err := local(ctx, q)
	if err != nil {
		return nil, err
	}
	available, err := notAdded(ctx, q)
	if err != nil {
		return nil, err
	}
	reviewed, _ := time.Parse(time.RFC3339, seen)
	next := func(x schedule.S, last time.Time) string {
		if t := x.Next(last, time.Now()); !t.IsZero() && !s.manual {
			return t.Format(time.RFC3339)
		}
		return ""
	}
	var path string
	if err := q.QueryRowContext(ctx, "SELECT file FROM pragma_database_list WHERE name='main'").Scan(&path); err != nil {
		return nil, err
	}
	folder := filepath.Dir(path)
	size := func(name string) (n int64) {
		for _, x := range []string{"", "-wal"} {
			if f, err := os.Stat(filepath.Join(folder, name+x)); err == nil {
				n += f.Size()
			}
		}
		return n
	}
	nextReview := next(o.Review, reviewed)
	if o.Review.Mode == schedule.Auto && !s.manual && !reviewed.IsZero() { // like the other hosts
		nextReview = reviewed.Add(time.Duration(o.Reports) * time.Minute).Format(time.RFC3339)
	}
	return map[string]any{"languages": available, "updates": o.Updates, "review": o.Review, "next_update": next(o.Updates, updated), "next_review": nextReview,
		"idle": o.Idle, "expiry": o.Expiry, "reports": o.Reports, "paces": channel.Paces, "news": o.News, "environments": o.Environments, "used": used, "paused": s.manual, "last_update": updated.Unix(),
		"idle_choices": idleChoices, "expiry_choices": expiryChoices, "row_choices": rowChoices,
		"startup": s.startupState(), "folder": folder, "own_size": size("sugaar.db"), "lists_size": size("sources.db")}, nil
}

// idle time chosen for the sessions.
func (s *Server) applyIdle(ctx context.Context) {
	o, err := readOptions(ctx, s.b)
	if err != nil {
		slog.Error("settings", "error", err)
		return
	}
	s.access.mu.Lock()
	s.access.idle = time.Duration(o.Idle) * time.Minute
	s.access.mu.Unlock()
}

func setting(ctx context.Context, q vault.Querier, key string) (string, error) {
	var v string
	err := q.QueryRowContext(ctx, "SELECT value FROM setting WHERE key=?", key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func setSetting(ctx context.Context, q vault.Querier, key, value string) error {
	_, err := q.ExecContext(ctx, "INSERT OR REPLACE INTO setting VALUES(?,?)", key, value)
	return err
}
