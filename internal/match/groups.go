package match

import (
	"cmp"
	"slices"
	"strings"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/version"
)

// Group is what gets updated together: a product, or the packages of a place.
type Group struct {
	Kind      string              `json:"kind"`
	Priority  int                 `json:"priority"`
	Product   string              `json:"product"` // empty for the packages of a place
	Version   string              `json:"version"`
	Exposure  string              `json:"exposure"`
	Where     []string            `json:"where"`
	CVEs      int                 `json:"cves"`
	KEV       []string            `json:"kev"`
	EPSS      float64             `json:"epss"`
	CVSS      float64             `json:"cvss"`
	Worsts    []string            `json:"worsts"`
	RaiseTo   string              `json:"raise_to"`
	LaterThan string              `json:"later_than"`
	Endless   int                 `json:"endless"`
	Probables int                 `json:"probables"`
	Place     string              `json:"place,omitempty"`
	Actions   map[string][]string `json:"actions,omitempty"`
}

// GroupFindings expects the findings in the order MatchAll gives.
func GroupFindings(hs []*Finding) []Group {
	type key struct{ kind, product, version, exposure string }
	g := map[key][]*Finding{}
	for _, h := range hs {
		k := key{h.Kind, h.Product, h.Version, h.Exposure}
		if h.Kind == "pkg" {
			k.product, k.version = h.Component, ""
		}
		g[k] = append(g[k], h)
	}
	out := []Group{}
	for _, v := range g {
		out = append(out, groupFindings(v))
	}
	slices.SortFunc(out, func(a, b Group) int {
		return cmp.Or(cmp.Compare(a.Priority, b.Priority), cmp.Compare(len(b.KEV), len(a.KEV)), cmp.Compare(b.EPSS, a.EPSS),
			cmp.Compare(b.CVSS, a.CVSS), strings.Compare(a.Product+a.Version+a.Place, b.Product+b.Version+b.Place),
			strings.Compare(a.Exposure, b.Exposure))
	})
	return out
}

func groupFindings(hs []*Finding) Group {
	g := Group{Kind: "product", Priority: hs[0].Priority, Product: hs[0].Product, Version: hs[0].Version,
		Exposure: hs[0].Exposure, KEV: []string{}}
	// They come sorted: the first appearance of each CVE is the one with the highest priority.
	var unique []*Finding
	seen := map[string]bool{}
	for _, h := range hs {
		where := h.Component
		if h.Environment != "" {
			where += " [" + h.Environment + "]"
		}
		g.Where = append(g.Where, where)
		g.EPSS, g.CVSS = max(g.EPSS, h.EPSS), max(g.CVSS, h.score())
		if !seen[h.CVE] {
			seen[h.CVE] = true
			unique = append(unique, h)
		}
	}
	slices.Sort(g.Where)
	g.Where, g.CVEs = slices.Compact(g.Where), len(unique)
	for i, h := range unique {
		if h.KEV != "" {
			g.KEV = append(g.KEV, h.CVE)
		}
		if i < 3 {
			g.Worsts = append(g.Worsts, h.CVE)
		}
		if h.Certainty == "probable" {
			g.Probables++
		}
	}
	slices.Sort(g.KEV)
	if hs[0].Kind == "pkg" {
		g.Kind, g.Product, g.Version, g.Place = "packages", "", "", hs[0].Component
		g.Actions = map[string][]string{}
		for _, h := range hs {
			g.Actions[h.Action] = append(g.Actions[h.Action], h.Product)
		}
		for a, ps := range g.Actions {
			slices.Sort(ps)
			g.Actions[a] = slices.Compact(ps)
		}
		return g
	}
	urgent := slices.DeleteFunc(slices.Clone(unique), func(h *Finding) bool { return h.Priority > 3 })
	if len(urgent) == 0 {
		urgent = unique
	}
	java := catalog.Of(g.Product).Java()
	for _, h := range urgent {
		if h.Fixed != "" && (g.RaiseTo == "" || version.Compare(h.Fixed, g.RaiseTo, java) > 0) {
			g.RaiseTo = h.Fixed
		}
		if h.Latest != "" && (g.LaterThan == "" || version.Compare(h.Latest, g.LaterThan, java) > 0) {
			g.LaterThan = h.Latest
		}
		if h.Fixed == "" && h.Latest == "" {
			g.Endless++
		}
	}
	// "≥ RaiseTo" is not enough if another vulnerability affects up to a newer version.
	if g.RaiseTo != "" && g.LaterThan != "" && version.Compare(g.RaiseTo, g.LaterThan, java) > 0 {
		g.LaterThan = ""
	}
	if g.LaterThan != "" {
		g.RaiseTo = ""
	}
	return g
}
