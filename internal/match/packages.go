package match

import (
	"context"
	"database/sql"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
	"github.com/vcarulla/sugaar/internal/version"
)

// The kernel is evaluated apart: what matters is the running one, not those left installed.
var isKernel = regexp.MustCompile(`^linux(-signed|-meta|-restricted-modules|-hwe|-lowlatency|-oem|$)`)

// IsKernel tells whether a package is the kernel, which changes its name from one series to another.
func IsKernel(pkg string) bool { return isKernel.MatchString(pkg) }

type missing struct {
	cve, pkg, version, fixed string
	action                   string
}

type installed struct{ version, partOf string }

// missingPatches are the published patches a place does not have: one per CVE and package.
//
// The action is update, reboot (the fixed kernel is already installed), pro (Ubuntu Pro is
// needed) or loose (apt no longer offers the package: usually a leftover from an older release).
func missingPatches(ctx context.Context, q vault.Querier, l model.Place) ([]missing, error) {
	has := map[string][]installed{}
	for p, v := range l.Packages {
		if !isKernel.MatchString(p) {
			has[p] = append(has[p], installed{v, ""})
		}
	}
	for p, s := range l.Loose {
		if !isKernel.MatchString(p) {
			has[p] = append(has[p], installed{s.Version, "loose"})
		}
	}
	if k := l.Kernel; k != nil {
		has[k.Source] = append(has[k.Source], installed{k.Version, "kernel"})
	}
	distro := l.Distro + ":" + l.Version
	if v := l.Packages[l.Distro]; strings.HasPrefix(l.Distro, "windows") {
		// Is it on a build that only exists as a hotpatch? Then it is compared with that series.
		var n int
		err := q.QueryRowContext(ctx, `SELECT count(*) FROM pkg_rule WHERE distro=?1 AND source=?2 AND fixed=?3
			AND NOT EXISTS(SELECT 1 FROM pkg_rule WHERE distro=?1 AND source=?4 AND fixed=?3)`,
			distro, l.Distro+feeds.Hotpatch, v, l.Distro).Scan(&n)
		if err != nil {
			return nil, err
		}
		if n > 0 {
			has = map[string][]installed{l.Distro + feeds.Hotpatch: {{v, ""}}}
		}
	}
	// The distinct fixes of what is installed, which are few, are compared first; then their CVEs are looked up.
	type fix struct{ source, fixed string }
	var fixes []fix
	st, err := q.PrepareContext(ctx, "SELECT DISTINCT fixed FROM pkg_rule WHERE distro=? AND source=? ORDER BY fixed")
	if err != nil {
		return nil, err
	}
	defer st.Close()
	for _, source := range slices.Sorted(maps.Keys(has)) {
		rows, err := st.QueryContext(ctx, distro, source)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			f := fix{source: source}
			if err := rows.Scan(&f.fixed); err != nil {
				rows.Close()
				return nil, err
			}
			fixes = append(fixes, f)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	type key struct{ cve, pkg, partOf string }
	by := map[key]missing{}
	for _, a := range fixes {
		outdated := slices.DeleteFunc(slices.Clone(has[a.source]), func(i installed) bool {
			return version.CompareDpkg(i.version, a.fixed) >= 0
		})
		if len(outdated) == 0 {
			continue
		}
		type row struct {
			cve string
			pro bool
		}
		rows, err := vault.Read(ctx, q, "SELECT cve, pro FROM pkg_rule WHERE distro=? AND source=? AND fixed=?",
			func(r *sql.Rows, f *row) error { return r.Scan(&f.cve, &f.pro) }, distro, a.source, a.fixed)
		if err != nil {
			return nil, err
		}
		for _, i := range outdated {
			action := "update"
			if i.partOf == "loose" {
				action = "loose"
			} else if i.partOf == "kernel" && slices.ContainsFunc(l.Kernels, func(k string) bool {
				return version.CompareDpkg(k, a.fixed) >= 0
			}) {
				action = "reboot"
			}
			for _, f := range rows {
				k := key{f.cve, a.source, i.partOf}
				// If a package had several fixes for the same CVE, the newest one counts.
				if previous, has := by[k]; has && version.CompareDpkg(previous.fixed, a.fixed) >= 0 {
					continue
				}
				x := missing{f.cve, a.source, i.version, a.fixed, action}
				if f.pro && action == "update" {
					x.action = "pro"
				}
				by[k] = x
			}
		}
	}
	return slices.Collect(maps.Values(by)), nil
}

func ofPackages(ctx context.Context, q vault.Querier, t model.All, fs *vulns, custom customs, decisions map[string][]model.Decision, today string, room func(*Finding) bool) ([]*Finding, error) {
	var out []*Finding
	for name, l := range t.Places {
		// The exposure comes from the system entered in the inventory.
		i := slices.IndexFunc(t.Inventory, func(f model.Row) bool { return f.Origin != "" && f.Origin == l.Origin })
		if i < 0 {
			continue
		}
		f := t.Inventory[i]
		xs, err := missingPatches(ctx, q, l)
		if err != nil {
			return nil, err
		}
		for _, x := range xs {
			h, err := fs.read(ctx, x.cve)
			if err != nil {
				return nil, err
			}
			h.Kind, h.Product, h.Version, h.Host = "pkg", strings.TrimSuffix(x.pkg, feeds.Hotpatch), x.version, model.HostFromOrigin(l.Origin)
			h.Component, h.Environment, h.Exposure, h.Seen = name, t.EnvironmentOf(f, h.Host), f.Exposure, l.Seen
			h.Certainty, h.Fixed, h.Action = "confirmed", x.fixed, x.action
			h.Sources = distroSource(l.Distro)
			h.add(custom.byCVE[x.cve])
			h.prioritize(t.Cards[h.Host].Importance)
			if x.action == "loose" && !h.exploited() && h.Priority < 5 {
				h.Priority, h.Reason = 5, msg.T("apt no longer offers this package: it is a leftover from an older release")
			}
			h.decide(decisions[h.CVE], today)
			if room(&h) { // before keeping it, not after
				out = append(out, &h)
			}
		}
	}
	return out, nil
}

func distroSource(d string) []string {
	switch d {
	case "ubuntu":
		return []string{"Ubuntu"}
	case "debian":
		return []string{"Debian"}
	}
	return []string{"Microsoft"}
}

// RebootPending: the system asks for it, or there is a newer kernel than the running one.
func RebootPending(l model.Place) bool {
	return l.Reboot || l.Kernel != nil && slices.ContainsFunc(l.Kernels, func(k string) bool {
		return version.CompareDpkg(k, l.Kernel.Version) > 0
	})
}

// NoList are the places whose distribution has no patch list.
func NoList(ls map[string]model.Place) []string {
	out := []string{}
	for n, l := range ls {
		if !feeds.WithList(l.Distro, l.Version) {
			out = append(out, n+" ("+l.Distro+" "+l.Version+")")
		}
	}
	slices.Sort(out)
	return out
}
