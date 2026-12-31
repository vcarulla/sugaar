package report

import (
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/vault"
)

// program: an application, recognized by its name.
func (p Product) program() bool {
	return strings.HasPrefix(p.Origin, ScopeApps+"/") || strings.HasPrefix(p.Origin, ScopeBrew+"/") || strings.HasPrefix(p.Origin, ScopeWindows+"/")
}

// search finds the NVD product. Both the name and the vendor must match: better to say it is unknown
// than to show the vulnerabilities of another program with the same name.
func (p Product) search(ctx context.Context, q vault.Querier) (string, error) {
	id, _, _ := strings.Cut(p.Origin, "#")
	if strings.HasPrefix(id, ScopeBrew+"/") {
		id, _, _ = strings.Cut(id, "@") // python@3.14
	}
	if n, has := catalog.ByProgram(id); has {
		return n, nil // empty: it is known not to be listed
	}
	_, name, _ := strings.Cut(id, "/")
	names := []string{name}
	if strings.HasPrefix(id, ScopeApps+"/") {
		names = []string{p.Title, name[strings.LastIndexByte(name, '.')+1:]}
	} else if strings.HasPrefix(id, ScopeWindows+"/") {
		names = []string{p.Title}
	}
	return feeds.Recognize(ctx, q, names, p.Hints)
}

var (
	looseVersion = regexp.MustCompile(`\d+(\.\d+)+`)
	oldTeams     = regexp.MustCompile(`^1\.00\.(\d)(\d{5})$`)
	shortVersion = regexp.MustCompile(`^\d+\.\d+\.\d+`)
)

// cleanVersion removes what some add to it: "7.1.5 (84650)", "Gramps-6.0.8-1".
func cleanVersion(s string) string {
	s = strings.TrimSpace(s)
	if v, _, _ := strings.Cut(s, " "); version.MatchString(v) {
		return v
	}
	return looseVersion.FindString(s)
}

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

// common words do not tell whose program it is.
var common = []string{"app", "apps", "client", "desktop", "mac", "macos", "osx", "electron", "www", "github", "gitlab",
	"com", "org", "net", "io", "dev", "sourceforge", "files", "download", "downloads", "pythonhosted", "pypi", "npmjs", "registry", "docs"}

// hintsOf gathers the words that may name the vendor.
func hintsOf(words []string) []string {
	ps := []string{}
	for _, p := range words {
		p = strings.ToLower(p)
		if len(p) > 1 && short(p, 100) && !slices.Contains(common, p) && !slices.Contains(ps, p) && len(ps) < 10 {
			ps = append(ps, p)
		}
	}
	return ps
}

// hintsFromURL: the owner on shared sites, or the domain.
func hintsFromURL(address string) []string {
	s := strings.TrimPrefix(strings.TrimPrefix(address, "https://"), "http://")
	host, path, _ := strings.Cut(s, "/")
	if strings.HasPrefix(host, "github.") || strings.HasPrefix(host, "gitlab.") || strings.HasPrefix(host, "codeberg.") {
		owner, _, _ := strings.Cut(path, "/")
		return []string{owner}
	}
	ps := strings.Split(host, ".")
	return ps[:len(ps)-1]
}
