package web

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/match"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

// errConfirm is not an error: the source can be read, but it is worth a look before using it.
type errConfirm struct {
	Fingerprint string  `json:"fingerprint"`
	Reasons     []msg.M `json:"reasons"`
}

func (*errConfirm) Error() string { return "the source needs confirmation" }

// How large a change has to be to draw attention.
const (
	manyVulns    = 50
	manyUrgent   = 10
	manyDoubtful = 20
	manyReopened = 5
)

// trySource saves it inside the transaction and measures what really changes on the hosts. If the
// person loading it does not accept, the transaction is undone and nothing is left.
func trySource(ctx context.Context, tx *sql.Tx, f *feeds.Custom, xs []feeds.Notice) ([]msg.M, error) {
	t, err := model.Read(ctx, tx)
	if err != nil {
		return nil, err
	}
	type key struct{ cve, product, version, component, environment string }
	type situation struct {
		urgent, reopened bool
	}
	measure := func() (map[key]situation, error) {
		hs, err := match.MatchAll(ctx, tx, t, model.Today())
		m := make(map[key]situation, len(hs))
		for _, h := range hs {
			m[key{h.CVE, h.Product, h.Version, h.Component, h.Environment}] = situation{h.Priority <= 2, h.Reopened != nil}
		}
		return m, err
	}
	before, err := measure()
	if err != nil {
		return nil, err
	}
	d, err := feeds.Compare(ctx, tx, f.ID, xs)
	if err != nil {
		return nil, err
	}
	unknowns, future, err := doubtful(ctx, tx, xs)
	if err != nil {
		return nil, err
	}
	if err := feeds.SaveCustom(ctx, tx, f, xs); err != nil {
		return nil, err
	}
	now, err := measure()
	if err != nil {
		return nil, err
	}
	// Distinct vulnerabilities are counted, as everywhere else: the same one can affect several hosts.
	old, added, urgent, reopened, places := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, 0
	for k := range before {
		old[k.cve] = true
	}
	for k, s := range now {
		a, wasPresent := before[k]
		if !wasPresent {
			added[k.cve] = true
			places++
		}
		if s.urgent && !a.urgent {
			urgent[k.cve] = true
		}
		if s.reopened && !a.reopened {
			reopened[k.cve] = true
		}
	}
	var ms []msg.M
	if len(added) >= manyVulns {
		ms = append(ms, msg.T("It adds {n} vulnerability, in {places} installations. Today you have {today}.|It adds {n} vulnerabilities, in {places} installations. Today you have {today}.",
			"n", len(added), "places", places, "today", len(old)))
	}
	if len(urgent) >= manyUrgent {
		ms = append(ms, msg.T("It puts {n} vulnerability in P1 or P2.|It puts {n} vulnerabilities in P1 or P2.", "n", len(urgent)))
	}
	if len(reopened) >= manyReopened {
		ms = append(ms, msg.T("It reopens {n} vulnerability you had already decided on.|It reopens {n} vulnerabilities you had already decided on.", "n", len(reopened)))
	}
	if d.Missing > 10 && 2*d.Missing > d.Before {
		ms = append(ms, msg.T("{n} of the {total} notices it had disappears or changes versions.|{n} of the {total} notices it had disappear or change versions.", "n", d.Missing, "total", d.Before))
	} else if d.RangesMissing > 10 && 2*d.RangesMissing > d.RangesBefore {
		ms = append(ms, msg.T("{n} of the {total} version ranges it had disappears.|{n} of the {total} version ranges it had disappear.", "n", d.RangesMissing, "total", d.RangesBefore))
	}
	if unknowns >= manyDoubtful && 2*unknowns > len(xs) {
		ms = append(ms, msg.T("{n} of its {total} notices is about a vulnerability NVD does not know.|{n} of its {total} notices are about vulnerabilities NVD does not know.", "n", unknowns, "total", len(xs)))
	}
	if future > 0 {
		ms = append(ms, msg.T("It has {n} notice about a vulnerability from a year that has not come yet.|It has {n} notices about vulnerabilities from a year that has not come yet.", "n", future))
	}
	return ms, nil
}

// doubtful counts notices about vulnerabilities NVD does not have, if already downloaded, and those from future years.
func doubtful(ctx context.Context, q vault.Querier, xs []feeds.Notice) (unknowns, future int, err error) {
	var hasNVD bool
	if err := q.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM meta WHERE key='nvd' AND value<>'')").Scan(&hasNVD); err != nil {
		return 0, 0, err
	}
	st, err := q.PrepareContext(ctx, "SELECT EXISTS(SELECT 1 FROM cve WHERE cve=?)")
	if err != nil {
		return 0, 0, err
	}
	defer st.Close()
	limit := fmt.Sprint(time.Now().Year() + 1) // by the end of the year, next year's are already being reserved
	for _, x := range xs {
		if x.CVE[4:8] > limit {
			future++
		}
		if hasNVD {
			var present bool
			if err := st.QueryRowContext(ctx, x.CVE).Scan(&present); err != nil {
				return 0, 0, err
			}
			if !present {
				unknowns++
			}
		}
	}
	return unknowns, future, nil
}

// addCustom adds a source, or replaces the file of an existing one.
func (s *Server) addCustom(r *http.Request, user string) error {
	p, err := ReadBody[struct {
		ID                    int64
		Name, Format, Address string
		Text, Accept          string
	}](r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	f := feeds.Custom{Name: p.Name, Format: p.Format, Address: p.Address}
	if p.ID != 0 {
		ps, err := feeds.Customs(ctx, s.b)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(ps, func(x feeds.Custom) bool { return x.ID == p.ID })
		if i < 0 {
			return msg.E("That source is no longer there.")
		}
		f = ps[i]
	}
	xs, err := feeds.PrepareCustom(ctx, &f, []byte(p.Text))
	if err != nil {
		return err
	}
	if f.ID != 0 {
		if same, err := feeds.SameNotices(ctx, s.b, f, xs); err != nil || same {
			return err
		}
	}
	return s.b.Tx(ctx, func(tx *sql.Tx) error {
		replaces := f.ID != 0
		reasons, err := trySource(ctx, tx, &f, xs)
		if err != nil {
			return err
		}
		// The fingerprint ties the permission to this content: if the file changed, it asks again.
		if len(reasons) > 0 {
			b, err := json.Marshal([]any{p.ID, f.Name, xs, reasons})
			if err != nil {
				return err
			}
			h := sha256.Sum256(b)
			if fingerprint := hex.EncodeToString(h[:]); p.Accept != fingerprint {
				return &errConfirm{fingerprint, reasons}
			}
		}
		action := msg.T("sources: added a custom one")
		detail := msg.T("{source}: {n} notice|{source}: {n} notices", "source", f.Name, "n", len(xs))
		if replaces {
			action = msg.T("sources: updated a custom one")
			detail = msg.T("{source}: {n} notice (before: {before})|{source}: {n} notices (before: {before})", "source", f.Name, "n", len(xs), "before", f.Notices)
		}
		if f.Address != "" {
			detail = msg.Join(", ", detail, msg.T("from {address}", "address", f.Address))
		}
		if len(reasons) > 0 {
			detail = msg.T("{what}. Accepted these warnings: {warnings}", "what", detail, "warnings", msg.Join(" ", reasons...))
		}
		return vault.LogAction(ctx, tx, user, action, detail)
	})
}

type customView struct {
	feeds.Custom
	Products int `json:"products"` // from the inventory, named by the source
}

func customState(ctx context.Context, q vault.Querier, inv []model.Row) ([]customView, error) {
	ps, err := feeds.Customs(ctx, q)
	if err != nil || len(ps) == 0 {
		return []customView{}, err
	}
	names := []string{}
	for _, f := range inv {
		names = append(names, f.Product)
	}
	slices.Sort(names)
	n, err := match.CustomCount(ctx, q, slices.Compact(names))
	xs := []customView{}
	for _, p := range ps {
		xs = append(xs, customView{p, n[p.Name]})
	}
	return xs, err
}

func removeCustom(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct{ ID int64 }](r)
	if err != nil {
		return action, detail, err
	}
	name, err := feeds.RemoveCustom(ctx, tx, p.ID)
	return msg.T("sources: removed a custom one"), msg.Text(name), err
}
