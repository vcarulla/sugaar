package web

import (
	"context"
	"database/sql"
	"net/http"

	"github.com/vcarulla/sugaar/internal/dates"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

// maxExport actions per file: more does not fit comfortably in a spreadsheet.
const maxExport = 200_000

// logged is one action. Numbers are consecutive: if one is missing, someone deleted a row.
type logged struct {
	Number int64  `json:"number"`
	Time   string `json:"time"`
	User   string `json:"user"`
	Action msg.M  `json:"action"`
	Detail msg.M  `json:"detail"`
}

type audit struct {
	Rows    []logged `json:"rows"`
	Missing int64    `json:"missing"` // numbers skipped within what was exported
	Version string   `json:"version"` // to be able to read it years from now
}

// exportLog gives the actions between two days, both included. Empty means no limit. It is logged too.
func (s *Server) exportLog(r *http.Request, user string) (any, error) {
	a := audit{Version: "sugaar-log-1"}
	p, err := ReadBody[struct{ From, Until string }](r)
	if err != nil {
		return a, err
	}
	for _, f := range []string{p.From, p.Until} {
		if f != "" && !dates.Valid(f) {
			return a, msg.E("The date does not exist or is not written as year-month-day.")
		}
	}
	if p.From != "" && p.Until != "" && p.From > p.Until {
		return a, msg.E("«From» cannot be later than «Until».")
	}
	if p.From > model.Today() {
		return a, msg.E("«From» cannot be a future date.")
	}
	ctx := r.Context()
	err = s.b.Tx(ctx, func(tx *sql.Tx) error {
		// The time is stored as local time: the first ten characters are the day the person saw.
		var err error
		a.Rows, err = vault.Read(ctx, tx, `SELECT id, time, user, action, detail FROM log
			WHERE (?1='' OR substr(time, 1, 10)>=?1) AND (?2='' OR substr(time, 1, 10)<=?2) ORDER BY id LIMIT ?3`, scanLogged, p.From, p.Until, maxExport+1)
		if err != nil {
			return err
		}
		n := len(a.Rows)
		if n > maxExport {
			return msg.E("There are more than {max} actions: choose a shorter period.", "max", maxExport)
		}
		if n == 0 {
			return msg.E("There are no actions on those dates.")
		}
		// Counted over the whole table: if the clock changed, order by number and by date do not match.
		// With no date limits, missing first or last ones are noticed too.
		from, until := a.Rows[0].Number, a.Rows[n-1].Number
		if p.From == "" {
			from = 1
		}
		if p.Until == "" {
			if err := tx.QueryRowContext(ctx, "SELECT seq FROM sqlite_sequence WHERE name='log'").Scan(&until); err != nil {
				return err
			}
		}
		var has int64
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM log WHERE id BETWEEN ? AND ?", from, until).Scan(&has); err != nil {
			return err
		}
		a.Missing = until - from + 1 - has
		what := []msg.M{msg.T("{n} action|{n} actions", "n", n)}
		if p.From != "" {
			what = append(what, msg.T("from {day}", "day", p.From))
		}
		if p.Until != "" {
			what = append(what, msg.T("until {day}", "day", p.Until))
		}
		return vault.LogAction(ctx, tx, user, msg.T("log: exported"), msg.Join(", ", what...))
	})
	return a, err
}

// scanLogged reads one row of the log.
func scanLogged(r *sql.Rows, x *logged) error {
	var action, detail string
	err := r.Scan(&x.Number, &x.Time, &x.User, &action, &detail)
	x.Action, x.Detail = msg.Load(action), msg.Load(detail)
	return err
}

// lastActions are the ones the page shows.
func lastActions(ctx context.Context, q vault.Querier) ([]logged, error) {
	return vault.Read(ctx, q, "SELECT id, time, user, action, detail FROM log ORDER BY id DESC LIMIT 300", scanLogged)
}

// logSummary says how much is stored and since when.
func logSummary(ctx context.Context, q vault.Querier) (map[string]any, error) {
	var n int
	var from string
	err := q.QueryRowContext(ctx, "SELECT count(*), coalesce((SELECT substr(time, 1, 10) FROM log ORDER BY id LIMIT 1), '') FROM log").Scan(&n, &from)
	return map[string]any{"total": n, "from": from}, err
}
