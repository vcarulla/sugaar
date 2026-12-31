// Package catalog knows the products: what NVD, the vendor and endoflife.date call them.
//
// It has two parts: the general one, which travels inside the program, and the one each installation
// adds, which is stored in its database.
package catalog

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"unicode"

	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/texts"
)

type Product struct {
	CPEs     []string `json:"cpes"`
	Part     string   `json:"part,omitempty"` // "o": firmware or operating system
	Kind     string   `json:"kind,omitempty"`
	Search   string   `json:"search,omitempty"`
	Vendor   []string `json:"vendor,omitempty"`
	Editions []string `json:"editions,omitempty"`
	EOL      string   `json:"eol,omitempty"`
	Images   []string `json:"images,omitempty"`
	Command  string   `json:"command,omitempty"` // if set, the image tag does not tell the version
	Own      bool     `json:"-"`                 // added by this installation
	Listed   bool     `json:"-"`                 // chosen from the NVD list
}

func (p Product) Java() bool   { return p.Kind == "java" }
func (p Product) System() bool { return p.Kind == "system" }

//go:embed products.json
var raw []byte

//go:embed programs.json
var rawPrograms []byte

// programs are the macOS and Homebrew ones whose name is not enough to find them in NVD: "app/us.zoom.xos".
// Empty: known to be missing there, with a name that resembles another product.
var programs = func() map[string]string {
	var m map[string]string
	if err := json.Unmarshal(rawPrograms, &m); err != nil {
		panic("invalid program list: " + err.Error())
	}
	return m
}()

// ByProgram tells which product an application is, if it is in Sugaar's own list.
func ByProgram(id string) (string, bool) {
	p, has := programs[id]
	return p, has
}

type index struct {
	products map[string]Product
	images   map[string]string // Docker repository -> product
	cpes     map[string]string
}

var (
	general = func() map[string]Product {
		m, err := Read(raw)
		if err != nil {
			panic("invalid catalog: " + err.Error())
		}
		return m
	}()
	current atomic.Pointer[index]
)

func init() { Add(nil) }

var (
	nameShape = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,60}$`)
	cpeShape  = regexp.MustCompile(`^[^:\s]{1,150}:[^:\s]{1,150}$`)
)

// Read parses and validates a catalog file.
func Read(raw []byte) (map[string]Product, error) {
	var m map[string]Product
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil {
		return nil, err
	}
	for n, p := range m {
		if !nameShape.MatchString(n) {
			return nil, msg.E("The product name «{name}» is not valid.", "name", shorten(n))
		}
		if slices.ContainsFunc(p.CPEs, func(c string) bool { return !cpeShape.MatchString(c) }) {
			return nil, msg.E("{name}: NVD names are written as vendor:product.", "name", n)
		}
		if len(p.Vendor) > 0 && strings.TrimSpace(p.Search) == "" {
			return nil, msg.E("{name}: «vendor» also needs «search».", "name", n)
		}
	}
	return m, nil
}

// shorten makes a wrong name safe to show: it may hold anything.
func shorten(s string) string { return texts.First(texts.Clean(s), 60) }

// Add puts the installation's own products next to the general ones. A general name cannot be overridden.
func Add(own map[string]Product) {
	x := &index{maps.Clone(general), map[string]string{}, map[string]string{}}
	for n, p := range own {
		if _, has := general[n]; !has {
			p.Own = true
			x.products[n] = p
		}
	}
	for n, p := range x.products {
		for _, c := range p.CPEs {
			x.cpes[cmp.Or(p.Part, "a")+":"+c] = n
		}
		for _, i := range p.Images {
			if x.images[i] == "" || !p.Own {
				x.images[i] = n
			}
		}
	}
	current.Store(x)
}

// Unlisted is the prefix of a product somebody typed and no list knows: "unlisted:Name". It cannot be
// evaluated. One that is only missing from the catalog is named "part:vendor:name", as in the NVD list.
const Unlisted = "unlisted:"

var listedShape = regexp.MustCompile(`^[aohf]:[^:]{1,200}:[^\pC]{1,300}$`)

// Of returns a product, empty if unknown.
func Of(name string) Product {
	p, has := current.Load().products[name]
	if !has && listedShape.MatchString(name) {
		return Product{CPEs: []string{name[2:]}, Part: name[:1], Listed: true}
	}
	return p
}

// Has tells whether it is in the catalog, general or own.
func Has(name string) bool {
	_, has := current.Load().products[name]
	return has
}

// Valid tells whether a name can be stored in the inventory.
func Valid(name string) bool {
	return Has(name) || listedShape.MatchString(name) || len(name) > len(Unlisted)+1 && strings.HasPrefix(name, Unlisted)
}

// Readable is for places without the lists at hand, such as the log: "apache http_server".
func Readable(name string) string {
	if s, ok := strings.CutPrefix(name, Unlisted); ok {
		return s
	}
	if Of(name).Listed {
		return strings.Replace(name[2:], ":", " ", 1)
	}
	return name
}

// ByCPE finds the catalog product that covers an NVD name ("a:traefik:traefik").
func ByCPE(cpe string) string { return current.Load().cpes[cpe] }

// Key keeps only letters and digits, to compare names written in different ways.
func Key(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, strings.ReplaceAll(s, "%3a", ""))
}

// ByImage tells which product a Docker image carries, by its repository.
func ByImage(repo string) string { return current.Load().images[repo] }

// Names in alphabetical order.
func Names() []string { return slices.Sorted(maps.Keys(current.Load().products)) }

// Own lists the installation's own products in alphabetical order.
func Own() []string {
	return slices.DeleteFunc(Names(), func(n string) bool { return !Of(n).Own })
}

// commonNames are everyday names that the public lists write differently or give to another product:
// plain "apache" is an old Debian package, and "exchange" a WordPress plugin.
var commonNames = map[string]string{
	"apache": "a:apache:http_server", "apache2": "a:apache:http_server", "httpd": "a:apache:http_server", "apachehttpd": "a:apache:http_server",
	"iis": "a:microsoft:internet_information_services", "mssql": "a:microsoft:sql_server", "exchange": "a:microsoft:exchange_server",
	"postgres": "postgresql", "ssh": "a:openbsd:openssh", "sshd": "a:openbsd:openssh", "esxi": "o:vmware:esxi", "vmwareesxi": "o:vmware:esxi",
	"vcenter": "a:vmware:vcenter_server", "mikrotik": "o:mikrotik:routeros", "proxmox": "proxmox-ve", "k8s": "a:kubernetes:kubernetes",
}

// Common gives the product a name usually means, or empty.
func Common(name string) string { return commonNames[Key(name)] }
