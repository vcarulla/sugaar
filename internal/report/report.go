// Package report is what an agent tells the server: versions, and nothing else.
//
// The server does not trust whoever reports: Validate checks everything before it is saved.
package report

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

// Schema goes up when the format stops being compatible.
const Schema = 1

// MaxBytes of a report. A normal one, with 2000 packages, takes about 100 KB.
const MaxBytes = 8 << 20

// MaxItems in the lists of a report, counted by their commas before reading it: empty items take almost
// nothing to send and a lot of memory.
const MaxItems = 200_000

// Scopes that an agent could read in full. Only there can something be said to be gone.
const (
	ScopeSystem   = "os"
	ScopePackages = "pkg"
	ScopeDocker   = "docker"
	ScopeApps     = "app"      // macOS applications
	ScopeBrew     = "brew"     // Homebrew
	ScopeWindows  = "win"      // programs installed on Windows
	ScopeAccounts = "win-user" // the ones that each person installed only for them
)

// Product detected. The origin is unique within the host, for example "docker/valkey/valkey".
type Product struct {
	Origin  string `json:"origin"`
	Name    string `json:"name"`    // empty: an image the agent does not know
	Version string `json:"version"` // empty: could not be found out
	Active  bool   `json:"active"`
	Base    string `json:"base"` // system inside the container
	BaseVer string `json:"base_ver"`
	// For programs: what they are called and whose they may be. The server uses it to find them in NVD.
	Title string   `json:"title,omitempty"`
	Hints []string `json:"hints,omitempty"`
}

type Report struct {
	Schema       int          `json:"schema"`
	Agent        string       `json:"agent"` // program version
	Platform     string       `json:"platform"`
	Place        *model.Place `json:"place"`
	Products     []Product    `json:"products"`
	Scopes       []string     `json:"scopes"`
	Uncatalogued []string     `json:"-"` // what is not in the lists; filled in by Resolve
	Notices      []msg.M      `json:"notices"`

	accounts bool // read also what each person installed only for them
}

// scopeOf tells who could say that something is gone. What has no detail, such as the system, never is.
func scopeOf(origin string) (scope string, withDetail bool) {
	scope, _, withDetail = strings.Cut(origin, "/")
	if scope == ScopeWindows && strings.HasSuffix(origin, onlyUser) {
		scope = ScopeAccounts
	}
	return scope, withDetail
}

func (i *Report) notify(m msg.M) { i.Notices = append(i.Notices, m) }

func (i *Report) has(origin string) bool {
	return slices.ContainsFunc(i.Products, func(p Product) bool { return p.Origin == origin })
}

var (
	pkg        = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,199}$`)
	pkgVersion = regexp.MustCompile(`^(\d{1,9}:)?[0-9A-Za-z.+~-]{1,200}$`)
	version    = regexp.MustCompile(`^\d[0-9A-Za-z.+~-]{0,99}$`)
	kernel     = regexp.MustCompile(`^[\w.+~-]{1,200}$`)
	origin     = regexp.MustCompile(`^(os|(pkg|docker)(/[A-Za-z0-9][\w.:/#+-]{0,300})?|(app|brew|win)/[A-Za-z0-9][\w.+@#-]{0,200}|pve|pbs|cloudflared|unifi-network)$`)
	number     = regexp.MustCompile(`^\d+(\.\d+){0,3}$`)
	cycle      = regexp.MustCompile(`^[a-z0-9.-]{0,40}$`)
	argument   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`)
)

const (
	maxApps     = 1000 // for everyone
	maxOwn      = 200  // of each person
	maxListed   = 1900 // in all
	maxPackages = 20_000
	maxProducts = 2_000
	maxSame     = 50 // of one product on one host
	maxArgs     = 10
	maxTexts    = 100 // in one message, counting those inside others
)

func short(s string, n int) bool {
	return len(s) <= n && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// fits checks a message that came from another computer: every text inside is printable and at most n
// bytes long, and there are only a few of them.
func fits(m msg.M, n int) bool {
	ok, texts := true, 0
	m.Map(func(s string) string {
		texts++
		ok = ok && short(s, n)
		return s
	})
	return ok && texts <= maxTexts && sameShape(m)
}

// sameShape as the messages of this program: few arguments, with a proper name and used once, and no
// formatting. As nothing is repeated, a message is never longer than the sum of its parts.
func sameShape(m msg.M) bool {
	if len(m.Args) > maxArgs || strings.ContainsAny(m.ID, "<>") || msg.Repeats(m.ID) {
		return false
	}
	for k, v := range m.Args {
		if !argument.MatchString(k) {
			return false
		}
		switch v := v.(type) {
		case msg.M:
			if !sameShape(v) {
				return false
			}
		case []msg.M:
			if slices.ContainsFunc(v, func(x msg.M) bool { return !sameShape(x) }) {
				return false
			}
		}
	}
	return true
}

// Resolve names what the agent did not know: the server has the NVD list and a catalog that may be
// newer. Whatever is still nameless goes to Uncatalogued. known has the product the inventory holds
// for each origin: if it was corrected by hand, that is respected.
func (i *Report) Resolve(ctx context.Context, q vault.Querier, known map[string]string) error {
	i.Uncatalogued = nil
	named := []Product{}
	for _, p := range i.Products {
		if p.program() {
			p.Name = known[p.Origin]
			if p.Name == "" {
				var err error
				if p.Name, err = p.search(ctx, q); err != nil {
					return err
				}
			}
			p.Version = trim(p.Name, p.Version)
		} else if p.Name == "" {
			p.Name = catalog.ByImage(p.image())
			if catalog.Of(p.Name).Command != "" {
				p.Version = "" // the tag of this image does not tell the version
			}
		}
		if p.Name != "" {
			named = append(named, p)
		} else if n := cmp.Or(p.Title, p.image()); p.Active && !slices.Contains(i.Uncatalogued, n) {
			i.Uncatalogued = append(i.Uncatalogued, n)
		}
	}
	i.Products = named
	return nil
}

func (p Product) image() string {
	r, _, _ := strings.Cut(strings.TrimPrefix(p.Origin, "docker/"), "#")
	return r
}

// wrong tells which field is not valid, as it is called in the report.
func wrong(what string) error { return msg.E("The report is not valid: {what}", "what", what) }

func wrongValue(field, s string) error { return wrong(fmt.Sprintf("%s: %.60q", field, s)) }

// Validate rejects the whole report if anything is not in the expected form.
func (i *Report) Validate() error {
	if i.Schema != Schema {
		return msg.E("The agent uses format {agent} and this server uses {server}: update the older one", "agent", i.Schema, "server", Schema)
	}
	if !short(i.Agent, 60) || !short(i.Platform, 60) {
		return wrong("agent")
	}
	if len(i.Products) > maxProducts || len(i.Notices) > 50 || len(i.Scopes) > 5 {
		return msg.E("The report is not valid: too many items")
	}
	for _, m := range i.Notices {
		if !fits(m, 500) {
			return wrong("notices")
		}
	}
	for _, a := range i.Scopes {
		if !slices.Contains([]string{ScopeSystem, ScopePackages, ScopeDocker, ScopeApps, ScopeBrew, ScopeWindows, ScopeAccounts}, a) {
			return wrong("scopes")
		}
	}
	seen := map[string]bool{}
	for _, p := range i.Products {
		has := catalog.Has(p.Name) || p.Name == "" && (strings.HasPrefix(p.Origin, "docker/") || p.program())
		if !has || !origin.MatchString(p.Origin) || seen[p.Origin] || p.Version != "" && !version.MatchString(p.Version) {
			return wrongValue("products", p.Origin)
		}
		if !short(p.Title, 200) || len(p.Hints) > 10 || slices.ContainsFunc(p.Hints, func(s string) bool { return !short(s, 100) }) {
			return wrongValue("title", p.Origin)
		}
		if p.Base != "" && (!pkg.MatchString(p.Base) || !number.MatchString(p.BaseVer)) {
			return wrongValue("base", p.Origin)
		}
		seen[p.Origin] = true
	}
	if i.Place == nil {
		return nil
	}
	return validatePlace(i.Place)
}

func validatePlace(l *model.Place) error {
	if l.Origin != "" || l.Seen != "" { // set by the server
		return wrong("origin, seen")
	}
	if !pkg.MatchString(l.Distro) || !number.MatchString(l.Version) || !short(l.Name, 200) || !cycle.MatchString(l.Cycle) ||
		!fits(l.Reason, 1000) || l.Lists < 0 || l.Lists > time.Now().Add(48*time.Hour).Unix() {
		return wrong("place")
	}
	if len(l.Packages)+len(l.Loose) == 0 || len(l.Packages)+len(l.Loose) > maxPackages || len(l.Added) > maxPackages || len(l.Kernels) > 200 {
		return msg.E("The report is not valid: no packages, or too many")
	}
	for p, v := range l.Packages {
		if !pkg.MatchString(p) || !pkgVersion.MatchString(v) {
			return wrongValue("packages", p)
		}
	}
	for p, s := range l.Loose {
		if !pkg.MatchString(p) || !pkgVersion.MatchString(s.Version) || len(s.Binaries) > 1000 {
			return wrongValue("loose", p)
		}
		for _, b := range s.Binaries {
			if !pkg.MatchString(b) {
				return wrongValue("binaries", b)
			}
		}
	}
	for _, p := range l.Added {
		if !pkg.MatchString(p) {
			return wrongValue("added", p)
		}
	}
	for _, v := range l.Kernels {
		if !pkgVersion.MatchString(v) {
			return wrong("kernels")
		}
	}
	if k := l.Kernel; k != nil && (!kernel.MatchString(k.Runs) || !pkg.MatchString(k.Source) || !pkgVersion.MatchString(k.Version)) {
		return wrong("kernel")
	}
	return nil
}
