package match

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/vault"
	"github.com/vcarulla/sugaar/internal/version"
)

// customs are the notices of the sources added by this installation, ready to be searched.
type customs struct {
	byProduct map[string][]feeds.Notice // key of the name, or NVD identifier
	byCVE     map[string][]feeds.Notice // those that name no product
}

func readCustoms(ctx context.Context, q vault.Querier) (customs, error) {
	p := customs{map[string][]feeds.Notice{}, map[string][]feeds.Notice{}}
	xs, err := feeds.Notices(ctx, q)
	for _, x := range xs {
		if x.Product == "" {
			p.byCVE[x.CVE] = append(p.byCVE[x.CVE], x)
			continue
		}
		k := x.Product
		if !catalog.Of(k).Listed {
			k = catalog.Key(k)
		}
		p.byProduct[k] = append(p.byProduct[k], x)
	}
	return p, err
}

// of gives the notices of an inventory product, recognized by its displayed name, by vendor and name, or
// by its NVD identifier.
func (p customs) of(ctx context.Context, q vault.Querier, product string) ([]feeds.Notice, error) {
	if len(p.byProduct) == 0 {
		return nil, nil
	}
	name, err := feeds.Name(ctx, q, product)
	if err != nil {
		return nil, err
	}
	c := catalog.Of(product)
	keys := []string{product, catalog.Key(name)}
	for _, x := range c.CPEs {
		keys = append(keys, cmp.Or(c.Part, "a")+":"+x, catalog.Key(x))
	}
	slices.Sort(keys)
	var xs []feeds.Notice
	for _, k := range slices.Compact(keys) {
		if k != "" {
			xs = append(xs, p.byProduct[k]...)
		}
	}
	return xs, nil
}

// add includes what the notices say. It can only raise the urgency.
func (h *Finding) add(xs []feeds.Notice) {
	for _, x := range xs {
		if !slices.Contains(h.Sources, x.Source) {
			h.Sources = append(slices.Clone(h.Sources), x.Source)
		}
		if x.Exploited && h.ExploitedPer == "" {
			h.ExploitedPer = x.Source
		}
		if x.CVSS > h.score() {
			n := x.CVSS
			h.CVSS = &n
			h.Control = h.Control || n >= 9
		}
	}
}

// reaching are the notices that touch a version, by CVE.
func reaching(v string, xs []feeds.Notice, java bool) map[string][]feeds.Notice {
	by := map[string][]feeds.Notice{}
	for _, x := range xs {
		if slices.ContainsFunc(x.Rules, func(r version.Rule) bool { return version.Affects(v, r, java) != version.No }) {
			by[x.CVE] = append(by[x.CVE], x)
		}
	}
	return by
}

// officialSources tells which official sources reach a version.
func officialSources(v string, rs []version.Rule, java bool) []string {
	nvd, vendor := false, false
	for _, r := range rs {
		found := &nvd
		if strings.HasPrefix(r.CPE, "vendor:") {
			found = &vendor
		}
		*found = *found || version.Affects(v, r, java) != version.No
	}
	xs := []string{}
	if nvd {
		xs = append(xs, "NVD")
	}
	if vendor {
		xs = append(xs, "Vendor")
	}
	return xs
}

// CustomCount tells, by source, how many inventory products it recognizes.
func CustomCount(ctx context.Context, q vault.Querier, products []string) (map[string]int, error) {
	p, err := readCustoms(ctx, q)
	if err != nil {
		return nil, err
	}
	n := map[string]int{}
	for _, x := range products {
		xs, err := p.of(ctx, q, x)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, a := range xs {
			if !seen[a.Source] {
				seen[a.Source] = true
				n[a.Source]++
			}
		}
	}
	return n, nil
}
