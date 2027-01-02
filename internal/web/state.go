package web

import (
	"cmp"
	"context"
	"database/sql"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/match"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/vault"
)

// What the page shows.

type rowWithHost struct {
	model.Row
	Host    string `json:"host"`
	Label   string `json:"label"`   // the environment that counts: its own or the host's
	Strange bool   `json:"strange"` // a version unlike the published ones, and nothing found for it
	// Pending vulnerabilities, not repeated, and the highest priority among them (0: none).
	CVEs     int `json:"cves"`
	Priority int `json:"priority"`
}

func (s *Server) state(ctx context.Context, user string) (map[string]any, error) {
	// A single transaction: everything shown is from the same instant.
	return look(ctx, s, func(tx *sql.Tx, pic *picture) (map[string]any, error) { return s.everything(ctx, tx, pic, user) })
}

func (s *Server) everything(ctx context.Context, tx *sql.Tx, pic *picture, user string) (map[string]any, error) {
	t, err := model.Read(ctx, tx)
	if err != nil {
		return nil, err
	}
	var language, view string
	if err := tx.QueryRowContext(ctx, "SELECT language, view FROM user WHERE name=?", user).Scan(&language, &view); err != nil {
		return nil, err
	}
	marks, err := s.pageMarks(ctx, tx) // before the agents: a call in between is noticed on the next look
	if err != nil {
		return nil, err
	}
	coverage, err := match.Coverage(ctx, tx, t.Inventory)
	if err != nil {
		return nil, err
	}
	names, link, err := productNames(ctx, tx, t.Inventory)
	if err != nil {
		return nil, err
	}
	inv, err := inventoryRows(ctx, tx, t, pic)
	if err != nil {
		return nil, err
	}
	uncovered, systems := []string{}, []string{}
	for p, n := range coverage {
		if n == 0 {
			uncovered = append(uncovered, p)
		}
	}
	slices.Sort(uncovered)
	known := catalog.Names()
	for _, n := range known {
		if catalog.Of(n).System() {
			systems = append(systems, n)
		}
	}
	today := model.Today()
	out := map[string]any{
		"mark": marks.Mark, "data": marks.Data, "today": today, "task": s.readTask(),
		"user": user, "language": language, "view": readView(view),
		"counts": pic.counts, "cloud": pic.cloud, "groups": pic.groups, "options": pic.options, "reopened": pic.reopened,
		"inventory": inv, "decisions": t.Decisions, "machines": machines(t, inv, pic),
		"catalog": known, "own": catalog.Own(), "systems": systems, "names": names, "link": link,
		"deadlines": match.Deadlines, "thresholds": map[string]float64{"epss": match.EPSSHigh, "epss_medium": match.EPSSMedium},
		"cut": pic.cut, "no_coverage": uncovered, "nvd_only": match.NvdOnly(t.Inventory), "no_list": match.NoList(t.Places),
	}
	// The rest are parts on their own: each one is read, and the first error counts.
	part := func(name string) func(any, error) {
		return func(x any, e error) { out[name], err = x, cmp.Or(err, e) }
	}
	part("support")(match.EvaluateSupport(ctx, tx, t, today))
	part("sources")(sourcesState(ctx, tx, pic.lists, coverage))
	part("custom_sources")(customState(ctx, tx, t.Inventory))
	part("history")(s.changes(ctx, tx, t, pic))
	part("log")(lastActions(ctx, tx))
	part("log_total")(logSummary(ctx, tx))
	part("newer")(s.newer(ctx, tx))
	out["program"] = s.programState()
	part("settings")(s.settingsState(ctx, tx))
	part("addons")(s.addonsState(ctx, tx))
	part("agents")(s.agentsState(ctx, tx))
	part("suspicions")(suspicions(ctx, tx))
	if err != nil {
		return nil, err
	}
	return out, nil
}

func inventoryRows(ctx context.Context, q vault.Querier, t model.All, pic *picture) ([]rowWithHost, error) {
	strange, err := match.Strange(ctx, q, t.Inventory)
	if err != nil {
		return nil, err
	}
	hosts, inv := t.Hosts(), make([]rowWithHost, 0, len(t.Inventory))
	for _, f := range t.Inventory {
		host := model.HostOf(f, hosts)
		label := t.EnvironmentOf(f, host)
		c := pic.rows[rowKey{f.Product, f.Version, f.Component, label}]
		inv = append(inv, rowWithHost{f, host, label, strange[f.ID] && !pic.affected[[2]string{f.Product, f.Version}], c.CVEs, c.Priority})
	}
	return inv, nil
}

// productNames as they are shown, and for those added by hand, the product of the lists they now match.
func productNames(ctx context.Context, q vault.Querier, inv []model.Row) (names, link map[string]string, err error) {
	names, link = map[string]string{}, map[string]string{}
	for _, f := range inv {
		if _, has := names[f.Product]; has || !strings.Contains(f.Product, ":") {
			continue
		}
		if names[f.Product], err = feeds.Name(ctx, q, f.Product); err != nil {
			return nil, nil, err
		}
		if !strings.HasPrefix(f.Product, catalog.Unlisted) {
			continue
		}
		v, err := feeds.Linkable(ctx, q, f.Product)
		if err != nil {
			return nil, nil, err
		}
		if v != "" {
			link[f.Product] = v
			if names[v], err = feeds.Name(ctx, q, v); err != nil {
				return nil, nil, err
			}
		}
	}
	return names, link, nil
}

func machines(t model.All, inv []rowWithHost, pic *picture) []map[string]any {
	places := map[string][]map[string]any{}
	for _, name := range slices.Sorted(maps.Keys(t.Places)) {
		l := t.Places[name]
		loose, kernel, added := map[string][]string{}, "", l.Added
		for p, s := range l.Loose {
			loose[p] = s.Binaries
		}
		if l.Kernel != nil {
			kernel = l.Kernel.Runs
		}
		if added == nil {
			added = []string{}
		}
		host := model.HostFromOrigin(l.Origin)
		places[host] = append(places[host], map[string]any{"place": name, "distro": l.Distro, "name": l.Name, "build": l.Packages[l.Distro], "version": l.Version,
			"auto": l.Auto, "lists": l.Lists, "added": added, "reason": l.Reason, "seen": l.Seen,
			"packages": len(l.Packages) + len(l.Loose), "kernel": kernel, "reboot": match.RebootPending(l), "loose": loose})
	}
	hosts := map[string]bool{}
	for n := range t.Cards {
		hosts[n] = true
	}
	for _, f := range inv {
		hosts[f.Host] = true
	}
	out := []map[string]any{}
	for _, n := range slices.Sorted(maps.Keys(hosts)) {
		card, has := t.Cards[n]
		if !has {
			card.Importance = "medium"
		}
		if places[n] == nil {
			places[n] = []map[string]any{}
		}
		c := pic.hosts[n]
		out = append(out, map[string]any{"host": n, "card": card, "places": places[n], "cves": c.CVEs, "priority": c.Priority, "patches": c.Patches})
	}
	return out
}

type tally struct {
	Day string `json:"day"`
	N   [5]int `json:"n"`
}

type difference struct {
	CVE     string `json:"cve"`
	Product string `json:"product"`
	Version string `json:"version"`
	Before  *int   `json:"before"`
	Now     *int   `json:"now"`
	Why     string `json:"why,omitempty"` // why it is no longer there
}

// history counts per day and tells what changed between the last two snapshots.
func history(ctx context.Context, q vault.Querier) (map[string]any, error) {
	days, changes := []tally{}, []difference{}
	_, err := vault.Read(ctx, q, "SELECT day, priority, n FROM day_summary ORDER BY 1", func(r *sql.Rows, _ *struct{}) error {
		var d string
		var p, n int
		if err := r.Scan(&d, &p, &n); err != nil {
			return err
		}
		if len(days) == 0 || days[len(days)-1].Day != d {
			days = append(days, tally{Day: d})
		}
		days[len(days)-1].N[p-1] = n
		return nil
	})
	if err != nil {
		return nil, err
	}
	if n := len(days); n > 1 {
		changes, err = vault.Read(ctx, q, `SELECT cve, product, version, max(iif(day=?1, priority, NULL)) a,
			max(iif(day=?2, priority, NULL)) b FROM snapshot WHERE day IN (?1, ?2) GROUP BY 1, 2, 3
			HAVING a IS NOT b ORDER BY 1, 2, 3`, func(r *sql.Rows, c *difference) error {
			return r.Scan(&c.CVE, &c.Product, &c.Version, &c.Before, &c.Now)
		}, days[n-2].Day, days[n-1].Day)
	}
	return map[string]any{"days": days, "changes": changes}, err
}

// marks change when there is something new to show. The page compares them to know whether to refresh.
type marks struct {
	Mark string  `json:"mark"` // hosts and changes made by someone
	Data float64 `json:"data"` // last list downloaded
}

// pageMarks also changes with the hosts that knock and do not get in. The assessment does not depend on them.
func (s *Server) pageMarks(ctx context.Context, q vault.Querier) (marks, error) {
	m, err := readMarks(ctx, q)
	_, n := s.strangers.list(time.Now())
	m.Mark += "|" + strconv.Itoa(n)
	return m, err
}

func readMarks(ctx context.Context, q vault.Querier) (m marks, err error) {
	err = q.QueryRowContext(ctx, `SELECT (SELECT coalesce(max(id), 0) FROM log) || '|' || (SELECT count(*) || coalesce(group_concat(seen), '') FROM agent)
		|| '|' || (SELECT count(*) || coalesce(group_concat(time), '') FROM suspicion)
		|| '|' || (SELECT count(*) FROM invitation WHERE expires>?), (SELECT coalesce(max(time), 0) FROM meta)`, time.Now().Unix()).Scan(&m.Mark, &m.Data)
	return m, err
}
