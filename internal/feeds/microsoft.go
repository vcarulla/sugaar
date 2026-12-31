package feeds

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"html"
	"regexp"
	"slices"
	"strings"

	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
	"github.com/vcarulla/sugaar/internal/version"
)

const (
	// How many months are downloaded the first time. After that they add up.
	msrcMonths = 12
	Hotpatch   = "-hotpatch"
)

var (
	monthShape = regexp.MustCompile(`^\d{4}-[A-Z][a-z]{2}$`)
	buildShape = regexp.MustCompile(`^(10\.0\.\d{5})\.\d{1,6}$`)
	isClient   = regexp.MustCompile(`(?i)^Windows 1[01] `)
	marks      = regexp.MustCompile(`<[^>]*>`)

	// Kinds of patch that count, and how the source of each one ends.
	patchKinds = map[string]string{"Security Update": "", "Security Hotpatch Update": Hotpatch}
)

// WithList: the systems with a list of patches, which are those in Distros and Windows 10, 11 and Server 2016 onwards.
func WithList(distro, v string) bool {
	return Distros[[2]string{distro, v}] != "" || (distro == "windows" || distro == "windows-server") && buildShape.MatchString(v+".0")
}

// msMonth is an entry of the list of months.
type msMonth struct{ ID, InitialReleaseDate, CurrentReleaseDate string }

func microsoftTask(b *vault.Vault) task {
	return task{"pkg:windows", eachDay, msrcMonths, func(ctx context.Context, step func(msg.M)) (int, error) {
		raw, err := bring(ctx, address(ctx, "microsoft")+"updates")
		if err != nil {
			return 0, err
		}
		var d struct{ Value []msMonth }
		if err := json.Unmarshal(raw, &d); err != nil {
			return 0, err
		}
		ms := slices.DeleteFunc(d.Value, func(m msMonth) bool { return !monthShape.MatchString(m.ID) })
		slices.SortFunc(ms, func(a, b msMonth) int { return strings.Compare(b.InitialReleaseDate, a.InitialReleaseDate) })
		if len(ms) < msrcMonths {
			return 0, msg.E("the list of months from Microsoft is incomplete")
		}
		total := 0
		for _, m := range ms[:msrcMonths] {
			var previous string
			err := b.QueryRowContext(ctx, "SELECT value FROM meta WHERE key=?", "msrc:"+m.ID).Scan(&previous)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return total, err
			}
			if previous == m.CurrentReleaseDate {
				continue // Microsoft has not changed it since the last download
			}
			n, err := download("microsoft", "cvrf/"+m.ID, func(ctx context.Context, raw []byte) (int, error) {
				n, err := LoadMicrosoft(ctx, b, m.ID, m.CurrentReleaseDate, raw)
				if err != nil {
					err = about(m.ID, err)
				}
				return n, err
			})(ctx)
			if err != nil {
				return total, err
			}
			total += n
			step(msg.T("{source}: {n} record|{source}: {n} records", "source", "Microsoft "+m.ID, "n", n))
		}
		return total, vault.Stamp(ctx, b.Sources, "pkg:windows", ms[0].ID)
	}}
}

type msText struct{ Value string }

// msRule is a patch: which Windows (with its number) and in which list. Its value is the build that fixes the CVE.
type msRule struct{ distro, cve, source string }

// readMicrosoft reads which Windows build fixes each CVE of a month.
//
// Windows 11 24H2 and Server 2025 share a number (26100) with different patches: they are kept apart.
// A host with hotpatch stays on a lower number than the normal patch and is fixed too: those
// numbers go with the source that ends in "-hotpatch".
func readMicrosoft(raw []byte) (map[msRule]string, map[string]cveData, error) {
	var d struct {
		ProductTree struct {
			FullProductName []struct{ ProductID, Value string }
		}
		Vulnerability []struct {
			CVE   string
			Title msText
			Notes []struct {
				Type  int
				Value string
			}
			CWE          []struct{ ID string }
			Remediations []struct {
				FixedBuild, SubType string
				ProductID           []string
			}
			CVSSScoreSets []struct {
				BaseScore float64
				Vector    string
				ProductID []string
			}
			RevisionHistory []struct{ Date string }
		}
	}
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&d); err != nil {
		return nil, nil, err
	}
	system := map[string]string{}
	for _, p := range d.ProductTree.FullProductName {
		if strings.HasPrefix(p.Value, "Windows Server ") {
			system[p.ProductID] = "windows-server"
		} else if isClient.MatchString(p.Value) {
			system[p.ProductID] = "windows"
		}
	}
	rules, cves := map[msRule]string{}, map[string]cveData{}
	for _, v := range d.Vulnerability {
		if !strings.HasPrefix(v.CVE, "CVE-") {
			continue
		}
		own := false
		for _, r := range v.Remediations {
			m := buildShape.FindStringSubmatch(r.FixedBuild)
			suffix, useful := patchKinds[r.SubType]
			if m == nil || !useful {
				continue
			}
			for _, id := range r.ProductID {
				s := system[id]
				if s == "" {
					continue
				}
				k := msRule{s + ":" + m[1], v.CVE, s + suffix}
				// If the vulnerability was fixed twice, the last one counts.
				if previous := rules[k]; previous == "" || version.CompareDpkg(previous, r.FixedBuild) < 0 {
					rules[k] = r.FixedBuild
				}
				own = true
			}
		}
		if !own {
			continue
		}
		x := cveData{text: v.Title.Value,
			refs: references([2]any{"https://msrc.microsoft.com/update-guide/vulnerability/" + v.CVE, []string{"Vendor Advisory"}})}
		for _, n := range v.Notes {
			if n.Type == 2 && n.Value != "" {
				x.text += ". " + strings.Join(strings.Fields(html.UnescapeString(marks.ReplaceAllString(n.Value, " "))), " ")
			}
		}
		for _, s := range v.CVSSScoreSets {
			if !slices.ContainsFunc(s.ProductID, func(id string) bool { return system[id] != "" }) {
				continue
			}
			if n, has := x.score.(float64); score(s.BaseScore) && (!has || s.BaseScore > n) {
				x.score, x.vector = s.BaseScore, s.Vector
				x.scoreVer = cmp.Or(vectorVersion(s.Vector), x.scoreVer)
			}
		}
		for _, r := range v.RevisionHistory {
			if f := day(r.Date); f > "2000" && (x.published == "" || f < x.published) {
				x.published = f
			}
		}
		cves[v.CVE] = x
	}
	// In the months without a hotpatch, those hosts install the normal patch.
	for k, v := range rules {
		if !strings.HasSuffix(k.source, Hotpatch) {
			h := msRule{k.distro, k.cve, k.source + Hotpatch}
			if rules[h] == "" {
				rules[h] = v
			}
		}
	}
	return rules, cves, nil
}

// LoadMicrosoft stores the Windows patches of a month.
func LoadMicrosoft(ctx context.Context, b *vault.Vault, month, revision string, raw []byte) (int, error) {
	rules, cves, err := readMicrosoft(raw)
	if err != nil {
		return 0, err
	}
	if len(rules) == 0 {
		return 0, msg.E("there are no Windows patches")
	}
	return len(rules), b.Sources.Tx(ctx, func(tx *sql.Tx) error {
		remove, err := tx.PrepareContext(ctx, "DELETE FROM pkg_rule WHERE distro LIKE 'windows%' AND cve=?")
		if err != nil {
			return err
		}
		defer remove.Close()
		before := 0
		for c := range cves {
			n, err := affected(remove.ExecContext(ctx, c))
			if err != nil {
				return err
			}
			before += n
		}
		if err := halt(ctx, before-len(rules), before, 100, 0.2,
			msg.T("{n} of {total} patches of {month} would disappear", "n", before-len(rules), "total", before, "month", month)); err != nil {
			return err
		}
		err = insert(ctx, tx, "INSERT INTO pkg_rule VALUES(?,?,?,?,0)", func(put func(...any) error) error {
			for k, v := range rules {
				if err := put(k.distro, k.cve, k.source, v); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		if err := saveCVE(ctx, tx, "Microsoft", cves); err != nil {
			return err
		}
		return vault.Stamp(ctx, tx, "msrc:"+month, revision)
	})
}
