package web

import (
	"cmp"
	"context"
	"database/sql"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/match"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/report"
	"github.com/vcarulla/sugaar/internal/vault"
)

// What was fixed on each host. A host is assessed right before and right after each report, with the same
// lists: what is no longer there is because something changed on the host, and not because of a decision or of
// what the lists say.

const maxFixed = 200 // groups shown at once

// hole is a vulnerability in a place, whatever the version.
type hole struct{ component, kind, product, cve string }

func holeOf(h *match.Finding) hole {
	return hole{h.Component, h.Kind, steady(h.Kind, h.Product), h.CVE}
}

// steady is a name that does not change when updating: each series of the kernel has its own.
func steady(kind, product string) string {
	if kind == "pkg" && match.IsKernel(product) {
		return "linux"
	}
	return product
}

// onlyOf leaves what belongs to a host.
func onlyOf(t model.All, host string, cards map[string]model.Card) model.All {
	t.Cards = cards
	hosts := t.Hosts()
	t.Inventory = slices.DeleteFunc(slices.Clone(t.Inventory), func(f model.Row) bool { return model.HostOf(f, hosts) != host })
	t.Places = maps.Clone(t.Places)
	maps.DeleteFunc(t.Places, func(_ string, l model.Place) bool { return model.HostFromOrigin(l.Origin) != host })
	return t
}

// sameVersions: most reports bring nothing new, and there is nothing to assess.
func sameVersions(a, b model.All) bool {
	return slices.EqualFunc(a.Inventory, b.Inventory, func(x, y model.Row) bool {
		return x.ID == y.ID && x.Product == y.Product && x.Version == y.Version && x.Component == y.Component
	}) && maps.EqualFunc(a.Places, b.Places, func(x, y model.Place) bool {
		return x.Distro == y.Distro && x.Version == y.Version && maps.Equal(x.Packages, y.Packages) && slices.Equal(x.Kernels, y.Kernels) &&
			maps.EqualFunc(x.Loose, y.Loose, func(p, q report.Loose) bool { return p.Version == q.Version }) &&
			(x.Kernel == nil) == (y.Kernel == nil) && (x.Kernel == nil || *x.Kernel == *y.Kernel)
	})
}

// patchList tells whether the patches of a system were downloaded, and whether they ever will be.
func patchList(ctx context.Context, q vault.Querier, l model.Place) (here, exists bool, err error) {
	key := "pkg:" + l.Distro + ":" + l.Version
	if strings.HasPrefix(l.Distro, "windows") {
		key = "pkg:windows"
	}
	err = q.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM meta WHERE key=?)", key).Scan(&here)
	return here, feeds.WithList(l.Distro, l.Version), err
}

// recordFixed compares a host with how it was, and saves what no longer affects it.
func recordFixed(ctx context.Context, tx *sql.Tx, before model.All, host string, byHand bool) error {
	after, err := model.Read(ctx, tx)
	if err != nil {
		return err
	}
	before, after = onlyOf(before, host, after.Cards), onlyOf(after, host, after.Cards)
	if sameVersions(before, after) {
		return nil
	}
	today := model.Today()
	was, err := match.MatchAll(ctx, tx, before, today)
	if err != nil {
		return err
	}
	is, err := match.MatchAll(ctx, tx, after, today)
	if err != nil {
		return err
	}
	if len(is) >= match.MaxPerHost {
		return nil // some were left out: that one is missing does not mean that it was fixed
	}
	if err := settleFixed(ctx, tx, after, is, host, today); err != nil {
		return err
	}
	open := map[hole]bool{}
	for i := range is {
		open[holeOf(&is[i])] = true
	}
	// Changing which product a row is, or where it is, fixes nothing.
	type product struct{ component, name string }
	renamed, versions := map[product]bool{}, map[product][]string{}
	now := map[int64]model.Row{}
	for _, f := range after.Inventory {
		now[f.ID] = f
		versions[product{f.Component, f.Product}] = append(versions[product{f.Component, f.Product}], f.Version)
	}
	for _, f := range before.Inventory {
		if x, has := now[f.ID]; has && (x.Product != f.Product || x.Component != f.Component) {
			renamed[product{f.Component, f.Product}] = true
		}
	}
	type list struct{ here, exists bool }
	lists := map[string]list{}
	for name, l := range after.Places {
		var x list
		if x.here, x.exists, err = patchList(ctx, tx, l); err != nil {
			return err
		}
		lists[name] = x
	}
	st, err := tx.PrepareContext(ctx, `INSERT INTO fixed(component, kind, product, cve, host, old, new, priority, kev, time, by_hand, waiting)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET host=excluded.host, old=excluded.old, new=excluded.new,
		priority=excluded.priority, kev=excluded.kev, time=excluded.time, by_hand=excluded.by_hand, waiting=excluded.waiting, back=''`)
	if err != nil {
		return err
	}
	defer st.Close()
	when := fixedNow()
	for i := range was {
		h := &was[i]
		k := holeOf(h)
		if open[k] || strings.HasPrefix(h.Decision, "not_applicable") {
			continue
		}
		open[k] = true // the same one in several copies is saved once, with its worst priority
		fresh, waiting := "", false
		if h.Kind == "product" {
			p := product{h.Component, h.Product}
			if renamed[p] {
				continue
			}
			if vs := versions[p]; slices.Contains(vs, "?") {
				continue // its version is no longer known
			} else if len(vs) > 0 {
				fresh = vs[len(vs)-1]
			}
		} else {
			l, has := after.Places[h.Component]
			if !has || !lists[h.Component].exists {
				continue // nobody can say how it is now
			}
			fresh, waiting = packageVersion(l, h.Product), !lists[h.Component].here
		}
		if _, err := st.ExecContext(ctx, k.component, k.kind, k.product, k.cve, host, h.Version, fresh, h.Priority, h.KEV != "", when, byHand, waiting); err != nil {
			return err
		}
	}
	return nil
}

func fixedNow() string { return time.Now().UTC().Format(time.RFC3339) } // in UTC, so that the text sorts by time

func packageVersion(l model.Place, name string) string {
	if match.IsKernel(name) {
		if l.Kernel == nil {
			return ""
		}
		return l.Kernel.Version
	}
	return cmp.Or(l.Packages[name], l.Loose[name].Version)
}

// settleFixed looks again at what was already saved, of a host or of all of them: what was waiting for a list is
// confirmed or discarded, and what affects again is marked.
func settleFixed(ctx context.Context, tx *sql.Tx, t model.All, hs []match.Finding, host, today string) error {
	type saved struct {
		hole
		waiting bool
	}
	xs, err := vault.Read(ctx, tx, "SELECT component, kind, product, cve, waiting FROM fixed WHERE back='' AND (?1='' OR host=?1)",
		func(r *sql.Rows, x *saved) error {
			return r.Scan(&x.component, &x.kind, &x.product, &x.cve, &x.waiting)
		}, host)
	if err != nil || len(xs) == 0 {
		return err
	}
	open := map[hole]bool{}
	for i := range hs {
		open[holeOf(&hs[i])] = true
	}
	here := map[string]bool{}
	for name, l := range t.Places {
		if here[name], _, err = patchList(ctx, tx, l); err != nil {
			return err
		}
	}
	const which = " WHERE component=? AND kind=? AND product=? AND cve=?"
	for _, x := range xs {
		q, args := "", []any{x.component, x.kind, x.product, x.cve}
		switch {
		case open[x.hole] && x.waiting:
			q = "DELETE FROM fixed" + which
		case open[x.hole]:
			q, args = "UPDATE fixed SET back=?"+which, append([]any{today}, args...)
		case x.waiting && here[x.component]:
			q = "UPDATE fixed SET waiting=0" + which
		default:
			continue
		}
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return err
		}
	}
	return nil
}

type fixedGroup struct {
	Time     string   `json:"time"`
	Host     string   `json:"host"`
	Place    string   `json:"place"`
	Kind     string   `json:"kind"`
	Product  string   `json:"product"` // as it is shown
	Old      string   `json:"old"`
	New      string   `json:"new"`
	ByHand   bool     `json:"by_hand"`
	Waiting  bool     `json:"waiting"`
	Back     string   `json:"back"`
	N        int      `json:"n"`
	Priority int      `json:"priority"`
	KEV      int      `json:"kev"`
	CVEs     []string `json:"cves"`
}

// fixed is the history of a host, or of all of them: a line for each update, the latest first.
func (s *Server) fixed(ctx context.Context, v url.Values, _ string) (any, error) {
	return look(ctx, s, func(tx *sql.Tx, _ *picture) (any, error) {
		host := v.Get("host")
		names := map[string]string{}
		gs, err := vault.Read(ctx, tx, `SELECT time, host, component, kind, product, old, new, by_hand, waiting, back, count(*), min(priority), sum(kev),
			group_concat(cve, ' ' ORDER BY priority, cve) FROM fixed WHERE ?1='' OR host=?1 GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9, 10
			ORDER BY time DESC, 12, host, component, product LIMIT ?2`, func(r *sql.Rows, g *fixedGroup) error {
			var cves string
			err := r.Scan(&g.Time, &g.Host, &g.Place, &g.Kind, &g.Product, &g.Old, &g.New, &g.ByHand, &g.Waiting, &g.Back, &g.N, &g.Priority, &g.KEV, &cves)
			g.CVEs = strings.Fields(cves)
			g.CVEs = g.CVEs[:min(len(g.CVEs), 100)]
			return err
		}, host, maxFixed+1)
		if err != nil {
			return nil, err
		}
		more := len(gs) > maxFixed
		gs = gs[:min(len(gs), maxFixed)]
		for i := range gs {
			if gs[i].Product, err = shownName(ctx, tx, gs[i].Product, names); err != nil {
				return nil, err
			}
		}
		out := map[string]any{"groups": gs, "more": more}
		var total, month int
		err = tx.QueryRowContext(ctx, "SELECT count(*), coalesce(sum(time>=?2), 0) FROM fixed WHERE (?1='' OR host=?1) AND waiting=0 AND back=''",
			host, time.Now().UTC().AddDate(0, 0, -30).Format(time.RFC3339)).Scan(&total, &month)
		out["total"], out["month"] = total, month
		return out, err
	})
}

func shownName(ctx context.Context, q vault.Querier, product string, known map[string]string) (string, error) {
	if !strings.Contains(product, ":") {
		return product, nil
	}
	if n, has := known[product]; has {
		return n, nil
	}
	n, err := feeds.Name(ctx, q, product)
	known[product] = n
	return n, err
}

type fixedRow struct {
	CVE      string `json:"cve"`
	Host     string `json:"host"`
	Place    string `json:"component"`
	Product  string `json:"product"`
	Old      string `json:"old"`
	New      string `json:"new"`
	Priority int    `json:"priority"`
	KEV      bool   `json:"kev"`
	Time     string `json:"time"`
	By       string `json:"by"`    // report or hand
	State    string `json:"state"` // fixed, waiting or back
	Back     string `json:"back"`
}

// fixedExport gives everything, one vulnerability in each row, in parts.
func (s *Server) fixedExport(ctx context.Context, v url.Values, _ string) (any, error) {
	return look(ctx, s, func(tx *sql.Tx, _ *picture) (any, error) {
		host, names, total := v.Get("host"), map[string]string{}, 0
		var stamp string // if something changes between two parts, they do not belong together
		if err := tx.QueryRowContext(ctx, `SELECT count(*), count(*)||'|'||coalesce(max(time), '')||'|'||coalesce(sum(back<>''), 0)||'|'||coalesce(sum(waiting), 0)
			FROM fixed WHERE ?1='' OR host=?1`, host).Scan(&total, &stamp); err != nil {
			return nil, err
		}
		pages := max(1, (total+exportRows-1)/exportRows)
		page, _ := strconv.Atoi(v.Get("page"))
		page = min(max(page, 1), pages)
		rows, err := vault.Read(ctx, tx, `SELECT cve, host, component, product, old, new, priority, kev, time, CASE WHEN by_hand THEN 'hand' ELSE 'report' END,
			CASE WHEN back<>'' THEN 'back' WHEN waiting THEN 'waiting' ELSE 'fixed' END, back FROM fixed WHERE ?1='' OR host=?1
			ORDER BY time DESC, host, component, kind, product, cve LIMIT ?2 OFFSET ?3`, func(r *sql.Rows, x *fixedRow) error {
			return r.Scan(&x.CVE, &x.Host, &x.Place, &x.Product, &x.Old, &x.New, &x.Priority, &x.KEV, &x.Time, &x.By, &x.State, &x.Back)
		}, host, exportRows, (page-1)*exportRows)
		if err != nil {
			return nil, err
		}
		for i := range rows {
			if rows[i].Product, err = shownName(ctx, tx, rows[i].Product, names); err != nil {
				return nil, err
			}
		}
		return map[string]any{"rows": rows, "total": total, "page": page, "pages": pages, "stamp": stamp}, nil
	})
}

// changes is the history, with the reason why each vulnerability is no longer there.
func (s *Server) changes(ctx context.Context, tx *sql.Tx, t model.All, pic *picture) (map[string]any, error) {
	h, err := history(ctx, tx)
	if err != nil {
		return nil, err
	}
	cs, days := h["changes"].([]difference), h["days"].([]tally)
	if len(cs) == 0 {
		return h, nil
	}
	type version struct{ cve, product, version string }
	decided, present := map[version]bool{}, map[[2]string]bool{}
	for i := range pic.all {
		if x := &pic.all[i]; x.Decision != "" {
			decided[version{x.CVE, x.Product, x.Version}] = true
		}
	}
	for _, f := range t.Inventory {
		present[[2]string{f.Product, f.Version}] = true
	}
	for _, l := range t.Places {
		for p, v := range l.Packages {
			present[[2]string{p, v}] = true
		}
		for p, x := range l.Loose {
			present[[2]string{p, x.Version}] = true
		}
		if l.Kernel != nil {
			present[[2]string{l.Kernel.Source, l.Kernel.Version}] = true
		}
	}
	fixed := map[version]bool{}
	_, err = vault.Read(ctx, tx, "SELECT DISTINCT cve, product, old FROM fixed WHERE waiting=0 AND back='' AND time>=?", func(r *sql.Rows, _ *struct{}) error {
		var x version
		err := r.Scan(&x.cve, &x.product, &x.version)
		fixed[x] = true
		return err
	}, startOf(days[len(days)-2].Day))
	if err != nil {
		return nil, err
	}
	for i := range cs {
		c := &cs[i]
		if c.Now != nil {
			continue
		}
		k := version{c.CVE, c.Product, c.Version}
		switch {
		case decided[k]:
			c.Why = "decided"
		case present[[2]string{c.Product, c.Version}]:
			c.Why = "lists"
		case fixed[k] || fixed[version{c.CVE, steady("pkg", c.Product), c.Version}]:
			c.Why = "fixed"
		default:
			c.Why = "gone"
		}
	}
	return h, nil
}

// startOf a day of this computer, written like the times saved.
func startOf(day string) string {
	t, err := time.ParseInLocation(time.DateOnly, day, time.Local)
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
