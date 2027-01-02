package intake

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/report"
	"github.com/vcarulla/sugaar/internal/vault"
)

// Resolve names what the agent did not know: the server has the NVD list and a catalog that may be
// newer. Whatever is still nameless goes to Uncatalogued. known has the product the inventory holds
// for each origin: if it was corrected by hand, that is respected.
func Resolve(ctx context.Context, q vault.Querier, i *report.Report, known map[string]string) error {
	i.Uncatalogued = nil
	named := []report.Product{}
	for _, p := range i.Products {
		if p.IsProgram() {
			p.Name = known[p.Origin]
			if p.Name == "" {
				var err error
				if p.Name, err = search(ctx, q, p); err != nil {
					return err
				}
			}
			p.Version = trim(p.Name, p.Version)
		} else if p.Name == "" {
			p.Name = catalog.ByImage(p.Image())
			if catalog.Of(p.Name).Command != "" {
				p.Version = "" // the tag of this image does not tell the version
			}
		}
		if p.Name != "" {
			named = append(named, p)
		} else if n := cmp.Or(p.Title, p.Image()); p.Active && !slices.Contains(i.Uncatalogued, n) {
			i.Uncatalogued = append(i.Uncatalogued, n)
		}
	}
	i.Products = named
	return nil
}

// search finds the NVD product. Both the name and the vendor must match: better to say it is unknown
// than to show the vulnerabilities of another program with the same name.
func search(ctx context.Context, q vault.Querier, p report.Product) (string, error) {
	id, _, _ := strings.Cut(p.Origin, "#")
	if strings.HasPrefix(id, report.ScopeBrew+"/") {
		id, _, _ = strings.Cut(id, "@") // python@3.14
	}
	if n, has := catalog.ByProgram(id); has {
		return n, nil // empty: it is known not to be listed
	}
	_, name, _ := strings.Cut(id, "/")
	names := []string{name}
	if strings.HasPrefix(id, report.ScopeApps+"/") {
		names = []string{p.Title, name[strings.LastIndexByte(name, '.')+1:]}
	} else if strings.HasPrefix(id, report.ScopeWindows+"/") {
		names = []string{p.Title}
	}
	return feeds.Recognize(ctx, q, names, p.Hints)
}

var (
	oldTeams     = regexp.MustCompile(`^1\.00\.(\d)(\d{5})$`)
	shortVersion = regexp.MustCompile(`^\d+\.\d+\.\d+`)
)

// trim leaves the version as the vendor writes it in its notices. Fortinet leaves out the build: with
// it, 7.4.3.1234 would look later than "up to 7.4.3".
func trim(product, v string) string {
	if strings.HasPrefix(product, "a:fortinet:") {
		if c := shortVersion.FindString(v); c != "" {
			return c
		}
	}
	if product == "a:microsoft:teams" {
		return oldTeams.ReplaceAllString(v, "1.$1.00.$2") // 1.00.626463 is 1.6.00.26463
	}
	return v
}
