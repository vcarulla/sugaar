package intake

import (
	"context"
	"database/sql"
	"slices"
	"strings"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/report"
	ver "github.com/vcarulla/sugaar/internal/version"
)

// Oddity is something in a report that a person should look at. It does not stop it: there is almost
// always an explanation.
type Oddity struct {
	Kind   string
	Detail msg.M
}

// Odd compares the report with what the host had reported before. It goes before Apply.
func Odd(ctx context.Context, tx *sql.Tx, host string, i *report.Report) ([]Oddity, error) {
	t, err := model.Read(ctx, tx)
	if err != nil {
		return nil, err
	}
	now := map[string]report.Product{}
	for _, p := range i.Products {
		now[p.Origin] = p
	}
	var missing, older []msg.M
	total := 0
	for _, f := range t.Inventory {
		o, own := strings.CutPrefix(f.Origin, host+"/")
		if !own {
			continue
		}
		p, has := now[o]
		scope, withDetail := report.ScopeOf(o)
		if withDetail && slices.Contains(i.Scopes, scope) {
			total++
			if !has {
				missing = append(missing, msg.Text(catalog.Readable(f.Product)))
			}
		}
		if has && p.Name == f.Product && p.Version != "" && f.Version != "?" && ver.Compare(p.Version, f.Version, false) < 0 {
			older = append(older, msg.T("{product} from {old} to {new}", "product", catalog.Readable(f.Product), "old", f.Version, "new", p.Version))
		}
	}
	var xs []Oddity
	many := func(missing, total, minimum int) bool { return missing >= minimum && missing*5 >= total } // a fifth of them
	if many(len(missing), total, 5) {
		xs = append(xs, Oddity{"missing", msg.T("{count} of {total} programs: {list}", "count", len(missing), "total", total, "list", first(missing))})
	}
	if l, has := t.Places[host]; has && i.Place != nil {
		if l.Distro != i.Place.Distro {
			// With another system, the packages cannot be compared.
			xs = append(xs, Oddity{"system", msg.T("from {old} to {new}", "old", l.Distro+" "+l.Version, "new", i.Place.Distro+" "+i.Place.Version)})
		} else {
			gone, back := comparePackages(l, *i.Place)
			older = append(older, back...)
			if many(len(gone), len(l.Packages), 20) {
				xs = append(xs, Oddity{"missing", msg.T("{count} of {total} packages: {list}", "count", len(gone), "total", len(l.Packages), "list", first(gone))})
			}
		}
	}
	if len(older) > 0 {
		xs = append(xs, Oddity{"downgraded", first(older)})
	}
	return xs, nil
}

// comparePackages gives the ones that are no longer there and the ones that went back to an older version.
func comparePackages(before, now model.Place) (gone, older []msg.M) {
	for n, v := range before.Packages {
		if fresh, has := now.Packages[n]; has {
			if ver.CompareDpkg(fresh, v) < 0 {
				older = append(older, msg.T("{product} from {old} to {new}", "product", n, "old", v, "new", fresh))
			}
		} else if _, loose := now.Loose[n]; !loose {
			gone = append(gone, msg.Text(n))
		}
	}
	return gone, older
}

// first names a few, and says how many more there are.
func first(xs []msg.M) msg.M {
	sortMessages(xs)
	if len(xs) == 1 {
		return xs[0]
	}
	if n := len(xs) - 5; n > 0 {
		return msg.T("{list} and {count} more", "list", xs[:5], "count", n)
	}
	return msg.T("{list}", "list", xs)
}
