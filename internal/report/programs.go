package report

import (
	"regexp"
	"slices"
	"strings"
)

// IsProgram: an application, recognized by its name.
func (p Product) IsProgram() bool {
	return strings.HasPrefix(p.Origin, ScopeApps+"/") || strings.HasPrefix(p.Origin, ScopeBrew+"/") || strings.HasPrefix(p.Origin, ScopeWindows+"/")
}

var looseVersion = regexp.MustCompile(`\d+(\.\d+)+`)

// cleanVersion removes what some add to it: "7.1.5 (84650)", "Gramps-6.0.8-1".
func cleanVersion(s string) string {
	s = strings.TrimSpace(s)
	if v, _, _ := strings.Cut(s, " "); version.MatchString(v) {
		return v
	}
	return looseVersion.FindString(s)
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
