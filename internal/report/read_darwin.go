//go:build darwin

package report

import (
	"bytes"
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/vcarulla/sugaar/internal/msg"
	ver "github.com/vcarulla/sugaar/internal/version"
)

const safari = "/System/Cryptexes/App/System/Applications/Safari.app"

func (i *Report) read(ctx context.Context) error {
	d, err := readPlist(ctx, "/System/Library/CoreServices/SystemVersion.plist")
	if err != nil {
		return msg.E("Could not read the macOS version: {err}", "err", err)
	}
	i.Products = append(i.Products, Product{Origin: ScopeSystem, Name: "macos", Title: "macOS", Version: cleanVersion(d["ProductVersion"]), Active: true})
	i.Scopes = append(i.Scopes, ScopeSystem)
	folders := []string{"/Applications"}
	if home, err := os.UserHomeDir(); err == nil {
		folders = append(folders, filepath.Join(home, "Applications"))
	}
	i.applications(ctx, folders, safari)
	i.homebrew([]string{"/opt/homebrew", "/usr/local"})
	return nil
}

// readPlist returns the texts of the first level. Apple's program converts them, because most come in a
// binary format.
func readPlist(ctx context.Context, path string) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "/usr/bin/plutil", "-convert", "xml1", "-o", "-", path).Output()
	if err != nil {
		return nil, err
	}
	return texts(b)
}

func texts(b []byte) (map[string]string, error) {
	d, m := xml.NewDecoder(bytes.NewReader(b)), map[string]string{}
	level, key := 0, ""
	for {
		t, err := d.Token()
		if errors.Is(err, io.EOF) {
			return m, nil
		} else if err != nil {
			return nil, err
		}
		switch x := t.(type) {
		case xml.StartElement:
			// plist > dict > key and string
			if level == 2 && (x.Name.Local == "key" || x.Name.Local == "string") {
				var s string
				if err := d.DecodeElement(&s, &x); err != nil {
					return nil, err
				}
				if x.Name.Local == "key" {
					key = s
				} else {
					m[key] = s
				}
				continue
			}
			level++
		case xml.EndElement:
			level--
		}
	}
}

type app struct {
	path string
	user bool // in the folder of the account
	p    *Product
	err  error
}

// findApps looks in the folders and one level deeper, where some vendors put theirs.
func (i *Report) findApps(folders, others []string) (as []*app, complete bool) {
	complete = true
	for n, c := range folders {
		es, err := os.ReadDir(c)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			i.Notify(msg.T("Could not read the applications folder"))
			complete = false
			continue
		}
		for _, e := range es {
			path := filepath.Join(c, e.Name())
			if strings.HasSuffix(path, ".app") {
				if e.IsDir() { // Safari is a link to the system: it goes apart
					as = append(as, &app{path: path, user: n > 0})
				}
				continue
			}
			inside, _ := filepath.Glob(filepath.Join(escape(path), "*.app"))
			for _, r := range inside {
				as = append(as, &app{path: r, user: n > 0})
			}
		}
	}
	for _, r := range others {
		if _, err := os.Stat(r); err == nil {
			as = append(as, &app{path: r})
		}
	}
	if len(as) > maxApps {
		i.Notify(msg.T("There are more than {max} applications: the rest were not read", "max", maxApps))
		as, complete = as[:maxApps], false
	}
	return as, complete
}

func (i *Report) applications(ctx context.Context, folders []string, others ...string) {
	as, complete := i.findApps(folders, others)
	var wg sync.WaitGroup
	turns := make(chan struct{}, 8)
	for _, a := range as {
		wg.Go(func() {
			turns <- struct{}{}
			defer func() { <-turns }()
			a.p, a.err = readApp(ctx, a.path)
		})
	}
	wg.Wait()
	seen, unreadable := map[string]int{}, 0
	for _, a := range as {
		if a.p == nil {
			unreadable++
			if a.err != nil {
				complete = false // it may be one already known: it is not taken as uninstalled
			}
			continue
		}
		if strings.HasPrefix(a.p.Origin, "app/com.google.Chrome.app.") {
			continue // a shortcut to a site
		}
		if a.user {
			a.p.Origin += onlyUser // the same application may also be in the shared folder
		}
		if !origin.MatchString(a.p.Origin) || !short(a.p.Title, 200) {
			unreadable++
			continue
		}
		if n, has := seen[a.p.Origin]; has { // two copies: the oldest counts
			if ver.Compare(a.p.Version, i.Products[n].Version, false) < 0 {
				i.Products[n] = *a.p
			}
			continue
		}
		seen[a.p.Origin] = len(i.Products)
		i.Products = append(i.Products, *a.p)
	}
	if unreadable > 0 {
		i.Notify(msg.T("{n} application does not tell its name or version|{n} applications do not tell their name or version", "n", unreadable))
	}
	if complete && ctx.Err() == nil {
		i.Scopes = append(i.Scopes, ScopeApps)
	}
}

var specials = strings.NewReplacer(`\`, `\\`, "*", `\*`, "?", `\?`, "[", `\[`)

func escape(path string) string { return specials.Replace(path) }

// readApp returns nothing if it is not an application, and an error if it is one but could not be read.
func readApp(ctx context.Context, path string) (*Product, error) {
	title := strings.TrimSuffix(filepath.Base(path), ".app")
	where := filepath.Join(path, "Contents/Info.plist")
	if _, err := os.Stat(where); errors.Is(err, fs.ErrNotExist) {
		// iPhone and iPad ones come inside another folder.
		xs, _ := filepath.Glob(filepath.Join(escape(path), "Wrapper", "*.app", "Info.plist"))
		if len(xs) == 0 {
			return nil, nil
		}
		where = xs[0]
	} else if err != nil {
		return nil, err
	}
	d, err := readPlist(ctx, where)
	if err != nil || d["CFBundleIdentifier"] == "" {
		return nil, err
	}
	v := cmp.Or(cleanVersion(d["CFBundleShortVersionString"]), cleanVersion(d["CFBundleVersion"]))
	id := d["CFBundleIdentifier"]
	return &Product{Origin: ScopeApps + "/" + id, Title: title, Version: v, Active: true, Hints: hintsOf(strings.Split(id, ".")[1:])}, nil
}

var brewSite = regexp.MustCompile(`(?m)^  (?:homepage|url) "([^"]+)"`)

// homebrew reads the folders instead of running brew: it is a program that anyone with that account can
// change, and it is slow too.
func (i *Report) homebrew(prefixes []string) {
	has, complete := false, true
	for _, prefix := range prefixes {
		es, err := os.ReadDir(filepath.Join(prefix, "Cellar"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			i.Notify(msg.T("Could not read Homebrew"))
			complete = false
			continue
		}
		has = true
		for _, e := range es {
			name := e.Name()
			if o := ScopeBrew + "/" + name; !e.IsDir() || !origin.MatchString(o) || i.has(o) {
				continue
			}
			p, ok := readFormula(prefix, name)
			if !ok {
				i.Notify(msg.T("Could not read {name}, from Homebrew", "name", name))
				complete = false
				continue
			}
			i.Products = append(i.Products, p)
		}
	}
	if complete && has {
		i.Scopes = append(i.Scopes, ScopeBrew)
	}
}

func readFormula(prefix, name string) (p Product, ok bool) {
	// opt/name points to the version in use; the others are leftovers.
	active, err := filepath.EvalSymlinks(filepath.Join(prefix, "opt", name))
	if err != nil {
		// Without that link, the oldest there is counts: it is the one that may have vulnerabilities.
		if active = oldest(filepath.Join(prefix, "Cellar", name)); active == "" {
			return p, false
		}
	}
	v, _, _ := strings.Cut(filepath.Base(active), "_") // _1: Homebrew rebuilt it, it is the same version
	var words []string
	if b, err := os.ReadFile(filepath.Join(active, ".brew", name+".rb")); err == nil {
		for _, m := range brewSite.FindAllSubmatch(b, 4) {
			words = append(words, hintsFromURL(string(m[1]))...)
		}
	}
	return Product{Origin: ScopeBrew + "/" + name, Title: name, Version: cleanVersion(v), Active: true, Hints: hintsOf(words)}, true
}

func oldest(folder string) (path string) {
	es, _ := os.ReadDir(folder)
	for _, e := range es {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") && (path == "" || ver.Compare(e.Name(), filepath.Base(path), false) < 0) {
			path = filepath.Join(folder, e.Name())
		}
	}
	return path
}
