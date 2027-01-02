package web

import (
	"cmp"
	"context"
	"database/sql"
	"net/http"
	"slices"
	"strings"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

// What is edited by hand: inventory, decisions and host cards.

var stateName = map[string]msg.M{"mitigated": msg.T("mitigated"), "not_applicable": msg.T("not applicable"), "accepted": msg.T("risk accepted")}

var exposureName = map[string]msg.M{"internet": msg.T("internet"), "internal": msg.T("internal"), "unknown": msg.T("unknown")}

var importanceName = map[string]msg.M{"high": msg.T("high"), "medium": msg.T("medium"), "low": msg.T("low")}

// editable is a row that knows how to check and save itself.
type editable[T any] interface {
	*T
	Clean() error
	Save(context.Context, vault.Querier) error
}

// kind of row that is edited one at a time.
type kind[T comparable] struct {
	table                   string
	added, changed, deleted msg.M // how it is written in the log
	describe                func(*T) msg.M
	saved                   func(model.All) []T
	id                      func(*T) *int64
	// review checks what depends on how the row was before; nil if it is new.
	review func(row, before *T) error
	// after runs once a change is saved, with everything as it was.
	after func(ctx context.Context, tx *sql.Tx, before model.All, row *T) error
}

var inventoryKind = kind[model.Row]{
	table: "inventory", added: msg.T("inventory: added"), changed: msg.T("inventory: changed"), deleted: msg.T("inventory: deleted"),
	describe: func(f *model.Row) msg.M {
		return msg.T("{product} {version} on {host}", "product", catalog.Readable(f.Product), "version", f.Version, "host", f.Component)
	},
	saved: func(t model.All) []model.Row { return t.Inventory },
	id:    func(f *model.Row) *int64 { return &f.ID },
	review: func(f, before *model.Row) error {
		if before == nil {
			before = &model.Row{Origin: f.Origin}
		}
		return cmp.Or(f.Respect(*before), f.Dates(*before, model.Today()))
	},
	after: func(ctx context.Context, tx *sql.Tx, before model.All, f *model.Row) error {
		return recordFixed(ctx, tx, before, model.HostOf(*f, before.Hosts()), true)
	},
}

var decisionKind = kind[model.Decision]{
	table: "decision", added: msg.T("decision: added"), changed: msg.T("decision: changed"), deleted: msg.T("decision: deleted"),
	describe: func(d *model.Decision) msg.M {
		return msg.T("{cve} on {host}: {state}", "cve", d.CVE, "host", d.Component, "state", stateName[d.State])
	},
	saved: func(t model.All) []model.Decision { return t.Decisions },
	id:    func(d *model.Decision) *int64 { return &d.ID },
	review: func(d, before *model.Decision) error {
		if before == nil {
			before = &model.Decision{}
		}
		return d.Dates(*before, model.Today())
	},
}

// edit adds (without `original`), changes, or deletes (without `row`).
func edit[T comparable, P editable[T]](k kind[T]) change {
	return func(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
		p, err := ReadBody[struct{ Row, Original *T }](r)
		if err != nil {
			return action, detail, err
		}
		if p.Row == nil && p.Original == nil {
			return action, detail, msg.E("The request is empty.")
		}
		var id int64
		var before model.All
		if p.Original != nil {
			// It must still be as the person editing it saw it.
			t, err := model.Read(ctx, tx)
			if err != nil {
				return action, detail, err
			}
			if !slices.Contains(k.saved(t), *p.Original) {
				return action, detail, model.ErrChange
			}
			id, before = *k.id(p.Original), t
		}
		if p.Row == nil {
			_, err := tx.ExecContext(ctx, "DELETE FROM "+k.table+" WHERE id=?", id)
			return k.deleted, k.describe(p.Original), err
		}
		if err := P(p.Row).Clean(); err != nil {
			return action, detail, err
		}
		*k.id(p.Row) = id
		if err := k.review(p.Row, p.Original); err != nil {
			return action, detail, err
		}
		if p.Original != nil && *p.Row == *p.Original {
			return action, detail, nil
		}
		action = k.added
		if p.Original != nil {
			action = k.changed
		}
		if err := P(p.Row).Save(ctx, tx); err != nil {
			return action, detail, err
		}
		if k.after != nil && p.Original != nil {
			err = k.after(ctx, tx, before, p.Row)
		}
		return action, k.describe(p.Row), err
	}
}

func reviewBatch(n int) error {
	if n < 1 || n > maxBatch {
		return msg.E("Choose between 1 and {max} rows.", "max", maxBatch)
	}
	return nil
}

func inventoryBatch(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct {
		Action, Exposure string
		Selected         []model.Row
	}](r)
	if err == nil {
		err = reviewBatch(len(p.Selected))
	}
	if err == nil && p.Action != "exposure" {
		err = msg.E("Unknown action.")
	}
	if err != nil {
		return action, detail, err
	}
	t, err := model.Read(ctx, tx)
	if err != nil {
		return action, detail, err
	}
	for _, f := range p.Selected {
		if !slices.Contains(t.Inventory, f) {
			return action, detail, model.ErrChange
		}
		f.Exposure = p.Exposure
		if err := f.Clean(); err != nil {
			return action, detail, err
		}
		if err := f.Save(ctx, tx); err != nil {
			return action, detail, err
		}
	}
	return msg.T("inventory: changed the exposure"), msg.T("{n} row to {exposure}|{n} rows to {exposure}", "n", len(p.Selected), "exposure", exposureName[p.Exposure]), nil
}

func decisionsBatch(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct {
		Action, State, Reason, Date, Expires string
		Selected                             []model.Decision
	}](r)
	if err == nil {
		err = reviewBatch(len(p.Selected))
	}
	if err != nil {
		return action, detail, err
	}
	t, err := model.Read(ctx, tx)
	if err != nil {
		return action, detail, err
	}
	switch p.Action {
	case "delete":
		for _, d := range p.Selected {
			if !slices.Contains(t.Decisions, d) {
				return action, detail, model.ErrChange
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM decision WHERE id=?", d.ID); err != nil {
				return action, detail, err
			}
		}
		return msg.T("decision: deleted"), msg.T("{n} decision|{n} decisions", "n", len(p.Selected)), nil
	case "decide":
		ds := []model.Decision{}
		for _, e := range p.Selected {
			ds = append(ds, model.Decision{CVE: e.CVE, Component: e.Component, State: p.State, Reason: p.Reason, Date: p.Date, Expires: p.Expires, View: e.View})
		}
		n, err := decideAll(ctx, tx, t.Decisions, ds)
		if err != nil || n == 0 {
			return action, detail, err
		}
		return msg.T("decision: added"), msg.T("{n} vulnerability as {state}: {reason}|{n} vulnerabilities as {state}: {reason}", "n", n, "state", stateName[p.State], "reason", p.Reason), nil
	}
	return action, detail, msg.E("Unknown action.")
}

// decideAll saves many decisions, except where one that still holds was already taken. It says how many it saved.
func decideAll(ctx context.Context, tx *sql.Tx, saved, ds []model.Decision) (n int, err error) {
	type key struct{ cve, component string }
	keyOf := func(d model.Decision) key { return key{d.CVE, strings.ToLower(d.Component)} }
	existing, today := map[key]model.Decision{}, model.Today()
	for _, d := range saved {
		if x, has := existing[keyOf(d)]; !has || !x.Covers(model.View{}, today) {
			existing[keyOf(d)] = d
		}
	}
	for _, d := range ds {
		if err := d.Clean(); err != nil {
			return 0, err
		}
		if err := d.Dates(model.Decision{}, today); err != nil {
			return 0, err
		}
		previous, has := existing[keyOf(d)]
		if has && previous.Covers(d.Knew(), today) {
			continue
		}
		d.ID = previous.ID // if it expired or was reopened, it is replaced
		if err := d.Save(ctx, tx); err != nil {
			return 0, err
		}
		existing[keyOf(d)] = d
		n++
	}
	return n, nil
}

// hasHost tells whether it is known: it has a card or is named in the inventory.
func hasHost(t model.All, host string) bool {
	hosts := t.Hosts()
	return slices.Contains(hosts, host) || slices.ContainsFunc(t.Inventory, func(f model.Row) bool { return model.HostOf(f, hosts) == host })
}

func saveCard(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct {
		Host string
		model.Card
	}](r)
	if err != nil {
		return action, detail, err
	}
	t, err := model.Read(ctx, tx)
	if err != nil {
		return action, detail, err
	}
	if !hasHost(t, p.Host) {
		return action, detail, msg.E("That host does not exist.")
	}
	if err := p.Card.Clean(); err != nil {
		return action, detail, err
	}
	if f, has := t.Cards[p.Host]; has && f == p.Card {
		return action, detail, nil
	}
	if err := model.SetEnvironment(ctx, tx, p.Host, p.Environment); err != nil {
		return action, detail, err
	}
	return msg.T("host: changed its card"), msg.T("{host}, importance: {importance}", "host", p.Host, "importance", importanceName[p.Importance]), p.Card.Save(ctx, tx, p.Host)
}

// reviewImport tells what a file would bring, without saving anything.
func (s *Server) reviewImport(r *http.Request, _ string) (any, error) {
	p, err := ReadBody[struct{ Text string }](r)
	if err != nil {
		return nil, err
	}
	t, err := model.Read(r.Context(), s.b)
	if err != nil {
		return nil, err
	}
	return model.ReadImport(p.Text, t.Inventory)
}

func importRows(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct{ Text string }](r)
	if err != nil {
		return action, detail, err
	}
	t, err := model.Read(ctx, tx)
	if err != nil {
		return action, detail, err
	}
	rows, err := model.ReadImport(p.Text, t.Inventory)
	if err != nil {
		return action, detail, err
	}
	n := 0
	for _, f := range rows {
		if !f.Error.Empty() {
			return action, detail, msg.E("Line {line} has an error: {err}", "line", f.Line, "err", f.Error)
		}
		if f.Duplicate {
			continue
		}
		n++
		if err := f.Row.Save(ctx, tx); err != nil {
			return action, detail, err
		}
	}
	if n == 0 {
		return action, detail, msg.E("There is nothing new to import.")
	}
	return msg.T("inventory: imported"), msg.T("{n} row|{n} rows", "n", n), nil
}
