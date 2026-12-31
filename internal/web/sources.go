package web

import (
	"context"
	"database/sql"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

// lists is what has to be counted in the whole public lists. It only changes when they do.
type lists struct {
	key                       string
	kev, epss, cves, products int
	missing                   []string
	orphans                   map[string]feeds.Orphan
}

func readLists(ctx context.Context, q vault.Querier) (*lists, error) {
	x := &lists{}
	err := q.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM kev), (SELECT count(*) FROM epss), (SELECT count(*) FROM cve), (SELECT count(*) FROM product)").
		Scan(&x.kev, &x.epss, &x.cves, &x.products)
	if err != nil {
		return nil, err
	}
	if x.missing, err = feeds.Missing(ctx, q); err != nil {
		return nil, err
	}
	x.orphans, err = feeds.Orphans(ctx, q)
	return x, err
}

func sourcesState(ctx context.Context, q vault.Querier, total *lists, coverage map[string]int) (map[string]any, error) {
	type mark struct {
		key, value string
		time       float64
	}
	ms, err := vault.Read(ctx, q, "SELECT key, value, time FROM meta ORDER BY key",
		func(r *sql.Rows, m *mark) error { return r.Scan(&m.key, &m.value, &m.time) })
	if err != nil {
		return nil, err
	}
	by, years, patches := map[string]mark{}, 0, []map[string]any{}
	for _, m := range ms {
		by[m.key] = m
		if strings.HasPrefix(m.key, "nvd:") {
			years++
		}
		if system, ok := strings.CutPrefix(m.key, "pkg:"); ok {
			patches = append(patches, map[string]any{"system": system, "value": m.value, "time": m.time})
		}
	}
	products := []map[string]any{}
	for _, p := range slices.Sorted(maps.Keys(coverage)) {
		c := catalog.Of(p)
		products = append(products, map[string]any{"product": p, "cves": coverage[p], "nvd": len(c.CPEs) > 0, "vendor": c.Search != "" || c.Listed})
	}
	out := map[string]any{
		"kev":       map[string]any{"version": by["kev"].value, "time": by["kev"].time, "rows": total.kev},
		"epss":      map[string]any{"version": by["epss"].value, "time": by["epss"].time, "rows": total.epss},
		"nvd":       map[string]any{"version": by["nvd"].value, "time": by["nvd"].time, "rows": total.cves, "products": total.products, "years": years},
		"support":   map[string]any{"time": by["eol"].time, "rows": by["eol"].value},
		"patches":   patches,
		"products":  products,
		"officials": feeds.Officials,
		"orphans":   total.orphans,
	}
	if out["settings"], err = feeds.ReadSettings(ctx, q); err != nil {
		return nil, err
	}
	if out["problems"], err = feeds.Problems(ctx, q); err != nil {
		return nil, err
	}
	if out["history"], err = feeds.History(ctx, q, 100); err != nil {
		return nil, err
	}
	out["contradictions"], err = feeds.Contradictions(ctx, q, total.missing, time.Now())
	return out, err
}

// adjustSource enables, disables or changes the address of a list.
func (s *Server) adjustSource(r *http.Request, user string) error {
	p, err := ReadBody[struct {
		ID string
		feeds.Setting
	}](r)
	if err != nil {
		return err
	}
	if s.readTask().Active {
		return msg.E("The lists are being downloaded. Try again when it finishes.")
	}
	ctx := r.Context()
	otherSite := false
	err = s.b.Tx(ctx, func(tx *sql.Tx) error {
		before, err := feeds.ReadSettings(ctx, tx)
		if err != nil {
			return err
		}
		if err := feeds.SaveSetting(ctx, tx, p.ID, p.Setting); err != nil {
			return err
		}
		now, err := feeds.ReadSettings(ctx, tx)
		if err != nil {
			return err
		}
		otherSite = before[p.ID].Address != now[p.ID].Address
		what := msg.T("{source}: enabled", "source", p.ID)
		if p.Disabled {
			what = msg.T("{source}: disabled", "source", p.ID)
		}
		if p.Address != "" {
			what = msg.Join(", ", what, msg.T("from {address}", "address", p.Address))
		}
		return vault.LogAction(ctx, tx, user, msg.T("sources: changed"), what)
	})
	if err != nil {
		return err
	}
	if p.Disabled {
		return feeds.Remove(ctx, s.b, p.ID)
	}
	if otherSite {
		return feeds.ChangedSite(ctx, s.b, p.ID)
	}
	return feeds.Expire(ctx, s.b, p.ID)
}
