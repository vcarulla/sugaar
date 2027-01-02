// Package intake is what Sugaar does with a report that was already validated: it names what the agent did not know,
// says what is odd in it, and saves it.
package intake

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/report"
	"github.com/vcarulla/sugaar/internal/vault"
)

// maxSame is how many of one product a host can have.
const maxSame = 50

// Apply saves a report that was already validated. Everything goes under the name the server gave
// the host: an agent cannot write over another one. It returns the changes, for the log.
func Apply(ctx context.Context, tx *sql.Tx, host string, i *report.Report, today string) ([]msg.M, error) {
	t, err := model.Read(ctx, tx)
	if err != nil {
		return nil, err
	}
	prefix := host + "/"
	if i.Place != nil {
		l := *i.Place
		l.Origin, l.Seen = prefix+report.ScopeSystem, today
		if err := model.SavePlace(ctx, tx, l, host); err != nil {
			return nil, err
		}
	}
	if _, has := t.Cards[host]; !has {
		if err := (model.Card{Importance: "medium"}).Save(ctx, tx, host); err != nil {
			return nil, err
		}
	}
	// Hosts that have not reported yet also count: what was entered by hand may be theirs.
	others, err := vault.Read(ctx, tx, "SELECT host FROM agent UNION SELECT host FROM invitation",
		func(r *sql.Rows, s *string) error { return r.Scan(s) })
	if err != nil {
		return nil, err
	}
	for _, n := range append(others, host) {
		if _, has := t.Cards[n]; !has {
			t.Cards[n] = model.Card{Importance: "medium"}
		}
	}
	link(t.Inventory, i.Products, host, t.Hosts())
	pending := map[string]model.Row{} // what the host had and has not been seen yet in this report
	for _, f := range t.Inventory {
		if strings.HasPrefix(f.Origin, prefix) {
			pending[f.Origin] = f
		}
	}
	reported := map[string]bool{}
	for _, p := range i.Products {
		reported[prefix+p.Origin] = true
	}
	// First what is gone, which makes room.
	var changes []msg.M
	same := map[string]int{} // how many the host has of each product
	for o, f := range pending {
		scope, withDetail := report.ScopeOf(strings.TrimPrefix(o, prefix))
		if reported[o] || !withDetail || !slices.Contains(i.Scopes, scope) {
			same[f.Product]++
			continue
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM inventory WHERE id=?", f.ID); err != nil {
			return nil, err
		}
		delete(pending, o)
		changes = append(changes, msg.T("{product} {version} is gone", "product", catalog.Readable(f.Product), "version", f.Version))
	}
	total, left := len(pending), 0
	for _, p := range i.Products {
		o := prefix + p.Origin
		f, known := pending[o]
		if !known && !p.Active {
			continue // a stopped container is not added on its own
		}
		// Each one costs memory and time to assess: a host cannot add them without end.
		if fresh := !known || f.Product != p.Name; fresh && same[p.Name] >= maxSame || !known && total >= report.MaxProducts {
			left++
			continue
		} else if fresh {
			same[p.Name]++
		}
		if !known {
			total++
		} else if f.Product != p.Name {
			same[f.Product]--
		}
		before := f.Version
		if !known {
			// From the inside there is no way to know if it is published: until confirmed, it counts as internet.
			f = model.Row{Component: host, Exposure: "unknown", Origin: o, Version: "?"}
			if p.IsProgram() || p.Origin == report.ScopeSystem { // used on the host itself, not a service
				f.Exposure = "internal"
			}
		}
		f.Locked = "component seen"
		if !p.IsProgram() { // for programs, which one it is can be corrected
			f.Locked += " product"
		}
		if p.Version != "" { // if it could not be read, the previous one stays
			f.Locked += " version"
			f.Version = p.Version
		}
		f.Product, f.Seen = p.Name, today
		// What the person wrote was checked when saved: an old text must not block a report.
		note, environment := f.Note, f.Environment
		f.Note, f.Environment = "", ""
		if err := f.Clean(); err != nil {
			return nil, err
		}
		f.Note, f.Environment = note, environment
		if err := f.Save(ctx, tx); err != nil {
			return nil, err
		}
		if !known {
			changes = append(changes, msg.T("new {product} {version}", "product", catalog.Readable(f.Product), "version", f.Version))
		} else if before != f.Version {
			changes = append(changes, msg.T("{product} went from {old} to {new}", "product", catalog.Readable(f.Product), "old", before, "new", f.Version))
		}
	}
	if left > 0 {
		i.Notify(msg.T("{n} product was left out: this host reports too many.|{n} products were left out: this host reports too many.", "n", left))
	}
	sortMessages(changes)
	if slices.Contains(i.Scopes, report.ScopeDocker) {
		if err := saveBases(ctx, tx, prefix, i.Products); err != nil {
			return nil, err
		}
	}
	return changes, nil
}

// Forget deletes everything a host reported. What was entered by hand and never detected stays.
func Forget(ctx context.Context, tx *sql.Tx, host string) error {
	for _, q := range []string{
		"DELETE FROM inventory WHERE substr(origin, 1, length(?1))=?1",
		"DELETE FROM base WHERE substr(origin, 1, length(?1))=?1",
		"DELETE FROM place WHERE substr(json_extract(data, '$.origin'), 1, length(?1))=?1",
	} {
		if _, err := tx.ExecContext(ctx, q, host+"/"); err != nil {
			return err
		}
	}
	return nil
}

// saveBases replaces the systems inside the containers of a host.
func saveBases(ctx context.Context, tx *sql.Tx, prefix string, ps []report.Product) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM base WHERE substr(origin, 1, length(?1))=?1", prefix); err != nil {
		return err
	}
	for _, p := range ps {
		if p.Base == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO base VALUES(?,?,?)", prefix+p.Origin, p.Base, p.BaseVer); err != nil {
			return err
		}
	}
	return nil
}

func sortMessages(ms []msg.M) {
	slices.SortFunc(ms, func(a, b msg.M) int { return strings.Compare(a.String(), b.String()) })
}

// Currents gives the product the inventory has for each origin of a host.
func Currents(ctx context.Context, q vault.Querier, host string) (map[string]string, error) {
	m := map[string]string{}
	_, err := vault.Read(ctx, q, "SELECT substr(origin, length(?1)+1), product FROM inventory WHERE substr(origin, 1, length(?1))=?1",
		func(r *sql.Rows, _ *struct{}) error {
			var o, p string
			err := r.Scan(&o, &p)
			m[o] = p
			return err
		}, host+"/")
	return m, err
}

// link joins what was entered by hand with what was detected, if there is no doubt which is which.
func link(rows []model.Row, ps []report.Product, host string, hosts []string) {
	used := map[string]bool{}
	for _, f := range rows {
		used[f.Origin] = true
	}
	for _, sameVersion := range []bool{true, false} {
		for _, p := range ps {
			o := host + "/" + p.Origin
			if used[o] {
				continue
			}
			var c []int
			for n, f := range rows {
				if f.Origin == "" && f.Product == p.Name && model.HostOf(f, hosts) == host &&
					(!sameVersion || f.Version == p.Version) {
					c = append(c, n)
				}
			}
			if len(c) == 1 {
				rows[c[0]].Origin, used[o] = o, true
			}
		}
	}
}

// LocalFingerprint takes the place of the key on the computer where Sugaar runs, which is read without
// a network. No agent can present it: theirs is always a SHA-256 digest.
const LocalFingerprint = "local"

// Agent is a host that reports on its own.
type Agent struct {
	Host         string   `json:"host"`
	Enrolled     string   `json:"enrolled"`
	Seen         string   `json:"seen"`
	Program      string   `json:"program"`
	Platform     string   `json:"platform"`
	Notices      []msg.M  `json:"notices"`
	Uncatalogued []string `json:"uncatalogued"`
	Local        bool     `json:"local"`    // the computer where Sugaar runs
	Renewed      string   `json:"renewed"`  // when its identity changed
	Previous     bool     `json:"previous"` // its agent is from a version that does not renew it
	Every        int      `json:"every"`    // minutes between its reports; 0 is the same as the others
	Asked        int64    `json:"asked"`    // when a person asked for a report that has not arrived
	Listens      bool     `json:"listens"`  // its agent can be told how often, and asked for a report
}

func Agents(ctx context.Context, q vault.Querier) ([]Agent, error) {
	return vault.Read(ctx, q, `SELECT host, enrolled, seen, program, platform, notices, uncatalogued, fingerprint='`+LocalFingerprint+`', renewed, seen<>'' AND server='',
		coalesce(every, 0), coalesce(asked, 0), coalesce(listens, 0) FROM agent LEFT JOIN pace USING(host) ORDER BY host`,
		func(r *sql.Rows, a *Agent) error {
			var notices, without string
			if err := r.Scan(&a.Host, &a.Enrolled, &a.Seen, &a.Program, &a.Platform, &notices, &without, &a.Local, &a.Renewed, &a.Previous, &a.Every, &a.Asked, &a.Listens); err != nil {
				return err
			}
			a.Uncatalogued, a.Previous, a.Notices = lines(without), a.Previous && !a.Local, []msg.M{}
			if notices == "" { // it has not reported yet
				return nil
			}
			return json.Unmarshal([]byte(notices), &a.Notices)
		})
}

func lines(s string) []string {
	if s == "" {
		return []string{}
	}
	return strings.Split(s, "\n")
}
