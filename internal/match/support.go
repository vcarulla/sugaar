package match

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/vault"
	"github.com/vcarulla/sugaar/internal/version"
)

// EolName is the endoflife.date name of the systems found inside containers.
var EolName = map[string]string{"alpine": "alpine-linux", "debian": "debian", "ubuntu": "ubuntu"}

type Support struct {
	Product     string `json:"product"`
	Version     string `json:"version"`
	Component   string `json:"component"`
	Environment string `json:"environment"`
	Base        string `json:"base"`
	Cycle       string `json:"cycle"`
	Until       string `json:"until"`
	Expired     bool   `json:"expired"`
	Days        *int   `json:"days"`
	Latest      string `json:"latest"`
	Upgrade     string `json:"upgrade"` // if the branch is out of support, the version to move to
}

// upgradeTo chooses the nearest supported branch upwards: the smallest change that gets patches again.
// It avoids those that expire in less than 90 days, unless there is no other.
func upgradeTo(cycles []Support, current, today string) string {
	limit := today
	if d, err := time.Parse(time.DateOnly, today); err == nil {
		limit = d.AddDate(0, 0, 90).Format(time.DateOnly)
	}
	var near, durable *Support
	less := func(c Support, best *Support) bool {
		return best == nil || version.Compare(c.Cycle, best.Cycle, false) < 0
	}
	for _, c := range cycles {
		if c.Cycle == "" || c.Cycle[0] < '0' || c.Cycle[0] > '9' || version.Compare(c.Cycle, current, false) <= 0 ||
			(c.Until == "" && c.Expired) || (c.Until != "" && c.Until <= today) {
			continue
		}
		if less(c, near) {
			near = &c
		}
		if (c.Until == "" || c.Until > limit) && less(c, durable) {
			durable = &c
		}
	}
	x := cmp.Or(durable, near)
	if x == nil {
		return ""
	}
	return cmp.Or(x.Latest, x.Cycle)
}

// EvaluateSupport of each inventory row and of the system inside each container.
func EvaluateSupport(ctx context.Context, q vault.Querier, t model.All, today string) ([]Support, error) {
	cycles := map[string][]Support{}
	_, err := vault.Read(ctx, q, "SELECT * FROM support", func(r *sql.Rows, s *Support) error {
		var n string
		if err := r.Scan(&n, &s.Cycle, &s.Until, &s.Expired, &s.Latest); err != nil {
			return err
		}
		cycles[n] = append(cycles[n], *s)
		return nil
	})
	if err != nil {
		return nil, err
	}
	byCPE := map[string]string{}
	_, err = vault.Read(ctx, q, "SELECT value, product FROM known WHERE kind='cpe'", func(r *sql.Rows, _ *struct{}) error {
		var c, n string
		err := r.Scan(&c, &n)
		byCPE[c] = n
		return err
	})
	if err != nil {
		return nil, err
	}
	eol := func(product string) string { return cmp.Or(catalog.Of(product).EOL, byCPE[product]) }
	out, hosts := []Support{}, t.Hosts()
	add := func(f model.Row, name, version, base string) {
		var s *Support
		// The most specific cycle that contains the version: 8.12.2 -> 8.12, not 8.
		for _, c := range cycles[name] {
			if strings.HasPrefix(version+".", c.Cycle+".") && (s == nil || len(c.Cycle) > len(s.Cycle)) {
				s = &c
			}
		}
		if s == nil {
			return
		}
		x := *s
		x.Product, x.Version, x.Component, x.Environment, x.Base = f.Product, f.Version, f.Component, t.EnvironmentOf(f, model.HostOf(f, hosts)), base
		if x.Until != "" {
			x.Expired = x.Until <= today
			end, err1 := time.Parse(time.DateOnly, x.Until)
			from, err2 := time.Parse(time.DateOnly, today)
			if err1 == nil && err2 == nil {
				d := int(end.Sub(from).Hours() / 24)
				x.Days = &d
			}
		}
		if x.Expired {
			x.Upgrade = upgradeTo(cycles[name], x.Cycle, today)
		}
		out = append(out, x)
	}
	byOrigin := map[string]model.Place{}
	for _, l := range t.Places {
		byOrigin[l.Origin] = l
	}
	for _, f := range t.Inventory {
		if c := byOrigin[f.Origin].Cycle; f.Origin != "" && c != "" {
			add(f, eol(f.Product), c, "")
		} else if f.Version != "?" {
			add(f, eol(f.Product), f.Version, "")
		}
	}
	for _, b := range t.Bases {
		i := slices.IndexFunc(t.Inventory, func(f model.Row) bool { return f.Origin != "" && f.Origin == b.Origin })
		if n := EolName[b.Base]; i >= 0 && n != "" {
			add(t.Inventory[i], n, b.Version, b.Base+" "+b.Version)
		}
	}
	slices.SortStableFunc(out, func(a, b Support) int {
		return cmp.Or(first(a.Expired, b.Expired), cmp.Compare(cmp.Or(a.Until, "9999"), cmp.Or(b.Until, "9999")), strings.Compare(a.Product, b.Product))
	})
	return out, nil
}
