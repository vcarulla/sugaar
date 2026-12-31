package feeds

import (
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/dates"
	"github.com/vcarulla/sugaar/internal/version"
)

type nvdItem struct {
	ID, Published, LastModified, VulnStatus string
	Descriptions                            []struct{ Lang, Value string }
	Metrics                                 struct {
		CvssMetricV31, CvssMetricV30, CvssMetricV40, CvssMetricV2 []metric
		SsvcV203                                                  []struct {
			SsvcData struct{ Options []map[string]any }
		}
	}
	Weaknesses []struct {
		Description []struct{ Value string }
	}
	References []struct {
		URL  string
		Tags []string
	}
	Configurations []struct {
		Operator string
		Nodes    []struct {
			CpeMatch []struct {
				Vulnerable                                   bool
				Criteria                                     string
				VersionStartIncluding, VersionStartExcluding string
				VersionEndIncluding, VersionEndExcluding     string
			}
		}
	}
	Affected []struct {
		AffectedData []struct {
			Vendor, Product any
			Platforms       []any
			Versions        []vendorVersion
		}
	}
}

type metric struct {
	Type     string
	CvssData struct {
		BaseScore             float64
		Version, VectorString string
	}
}

type vendorVersion struct {
	Version, LessThan, LessThanOrEqual any
	Status                             string
	Changes                            []struct {
		At     any
		Status string
	}
}

func text(x any) string {
	switch v := x.(type) {
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return ""
}

// cvss prefers v3.1, which is comparable, and within each version the score from NVD.
func (i nvdItem) cvss() (base *float64, ver, vector string) {
	m := i.Metrics
	for _, ms := range [][]metric{m.CvssMetricV31, m.CvssMetricV30, m.CvssMetricV40, m.CvssMetricV2} {
		if len(ms) == 0 {
			continue
		}
		d := ms[max(0, slices.IndexFunc(ms, func(m metric) bool { return m.Type == "Primary" }))].CvssData
		if !score(d.BaseScore) {
			continue
		}
		return &d.BaseScore, d.Version, d.VectorString
	}
	return nil, "", ""
}

var cweShape = regexp.MustCompile(`^CWE-\d+$`)

func (i nvdItem) cwe() string {
	var ds []string
	for _, w := range i.Weaknesses {
		for _, d := range w.Description {
			if cweShape.MatchString(d.Value) {
				ds = append(ds, d.Value)
			}
		}
	}
	slices.Sort(ds)
	return strings.Join(slices.Compact(ds), ",")
}

// refs keeps 12 http(s) references, first the ones with a patch, an advisory or an exploit.
func (i nvdItem) refs() string {
	type ref struct {
		url  string
		tags []string
	}
	var rs []ref
	for _, r := range i.References {
		if !strings.HasPrefix(r.URL, "https://") && !strings.HasPrefix(r.URL, "http://") {
			continue
		}
		n := slices.IndexFunc(rs, func(x ref) bool { return x.url == r.URL })
		if n < 0 {
			n = len(rs)
			rs = append(rs, ref{r.URL, []string{}})
		}
		rs[n].tags = append(rs[n].tags, r.Tags...)
	}
	useful := func(r ref) bool {
		return slices.ContainsFunc(r.tags, func(t string) bool {
			return t == "Patch" || t == "Vendor Advisory" || t == "Exploit"
		})
	}
	slices.SortStableFunc(rs, func(a, b ref) int {
		if useful(a) == useful(b) {
			return 0
		} else if useful(a) {
			return -1
		}
		return 1
	})
	out := [][2]any{}
	for _, r := range rs[:min(len(rs), 12)] {
		slices.Sort(r.tags)
		out = append(out, [2]any{r.url, slices.Compact(r.tags)})
	}
	return references(out...)
}

// references as they are stored: a list of addresses, each with its tags.
func references(rs ...[2]any) string {
	b, _ := json.Marshal(rs)
	return string(b)
}

// ssvc is the analysis by CISA: exploitation, automatable or technicalImpact.
func (i nvdItem) ssvc(what string) string {
	for _, m := range i.Metrics.SsvcV203 {
		for _, o := range m.SsvcData.Options {
			if e, has := o[what]; has {
				return text(e)
			}
		}
	}
	return ""
}

// key of a product as a source names it.
type key struct{ part, vendor, name string }

var systemName = strings.NewReplacer("_", "", " ", "", `\`, "")

// systems translates the names used by NVD and the vendors. If any is not a known system it returns
// empty: when in doubt, the vulnerability applies to all of them.
func systems(names []string) string {
	var ss []string
	for _, n := range names {
		n = systemName.Replace(strings.ToLower(n))
		switch {
		case strings.HasPrefix(n, "windows"):
			n = "windows"
		case strings.HasPrefix(n, "macos"):
			n = "macos"
		case n == "linux", n == "linuxkernel":
			n = "linux"
		case n == "android":
		case n == "iphoneos", n == "ipados", n == "ios":
			n = "ios"
		case n == "wordpress", n == "joomla!", n == "drupal", n == "jenkins", n == "node.js",
			n == "visualstudiocode", n == "chrome", n == "firefox":
			// An addon for another program: it may have the same name as one installed on the system.
			n = "addon"
		default:
			return ""
		}
		ss = append(ss, n)
	}
	slices.Sort(ss)
	return strings.Join(slices.Compact(ss), ",")
}

func (i nvdItem) cpeRules() map[key][]version.Rule {
	rs := map[key][]version.Rule{}
	for _, c := range i.Configurations {
		where := ""
		if c.Operator == "AND" { // "this program, running on Windows"
			for _, n := range c.Nodes {
				var os []string
				for _, m := range n.CpeMatch {
					p := strings.Split(m.Criteria, ":")
					if m.Vulnerable || len(p) < 5 || p[2] != "o" {
						os = nil
						break
					}
					os = append(os, p[4])
				}
				where = cmp.Or(where, systems(os))
			}
		}
		for _, n := range c.Nodes {
			for _, m := range n.CpeMatch {
				p := strings.Split(strings.ReplaceAll(m.Criteria, `\:`, "%3a"), ":")
				if !m.Vulnerable || len(p) < 11 {
					continue
				}
				k := key{p[2], p[3], p[4]}
				rs[k] = append(rs[k], version.Rule{Version: strings.ReplaceAll(p[5], `\`, ""), Patch: p[6], Edition: p[9],
					FromInc: m.VersionStartIncluding, FromExc: m.VersionStartExcluding,
					ToInc: m.VersionEndIncluding, ToExc: m.VersionEndExcluding,
					Systems: cmp.Or(systems([]string{p[10]}), where)})
			}
		}
	}
	return rs
}

var (
	startsNumber = regexp.MustCompile(`^v?\d`)
	rangeStretch = regexp.MustCompile(`(>=|<=|<|>|=)?\s*(v?\d[\w.+-]*)`)
)

func (v vendorVersion) ranges() []version.Rule {
	from, toInc, toExc := text(v.Version), text(v.LessThanOrEqual), text(v.LessThan)
	if toInc+toExc != "" {
		if !startsNumber.MatchString(from) {
			from = ""
		}
		if toInc == "*" || toExc == "*" {
			// "*" means no limit. With `changes`, each fixed version closes its branch.
			last := ""
			for _, c := range v.Changes {
				if at := text(c.At); c.Status == "unaffected" && (last == "" || version.Compare(at, last, false) > 0) {
					last = at
				}
			}
			if last != "" {
				return []version.Rule{{FromInc: from, ToExc: last}}
			}
		}
		return []version.Rule{{FromInc: from, ToInc: strings.TrimPrefix(toInc, "*"),
			ToExc: strings.TrimPrefix(toExc, "*")}}
	}
	var rs []version.Rule
	for stretch := range strings.SplitSeq(from, "||") {
		parts := rangeStretch.FindAllStringSubmatch(stretch, -1)
		var r version.Rule
		for _, p := range parts {
			switch p[1] {
			case ">=":
				r.FromInc = p[2]
			case ">":
				r.FromExc = p[2]
			case "<=":
				r.ToInc = p[2]
			case "<":
				r.ToExc = p[2]
			}
		}
		if r == (version.Rule{}) && len(parts) == 1 {
			r.FromInc, r.ToInc = parts[0][2], parts[0][2]
		}
		if r != (version.Rule{}) {
			rs = append(rs, r)
		}
	}
	return rs
}

// vendorRules uses what the vendor declared in the CVEs that NVD has not analyzed.
func (i nvdItem) vendorRules() map[key][]version.Rule {
	rs := map[key][]version.Rule{}
	clean := func(x any) string { return strings.ToLower(strings.TrimSpace(text(x))) }
	for _, f := range i.Affected {
		for _, a := range f.AffectedData {
			k := key{VendorPart, clean(a.Vendor), clean(a.Product)}
			if k.name == "" || k.name == "n/a" {
				continue
			}
			var ps []string
			for _, p := range a.Platforms {
				ps = append(ps, text(p))
			}
			for _, v := range a.Versions {
				if v.Status != "affected" {
					continue
				}
				for _, r := range v.ranges() {
					r.Version, r.Patch, r.Edition, r.Systems = "*", "*", "*", systems(ps)
					rs[k] = append(rs[k], r)
				}
			}
		}
	}
	return rs
}

// nvdRow is a CVE ready to be stored.
type nvdRow struct {
	values   []any // in the order of the cve table
	rejected bool
	cve      string
	modified string
	ranges   []rangesOf
}

type rangesOf struct {
	key    key
	ranges []byte
}

func (i nvdItem) row(c *compressor) nvdRow {
	// A future date would freeze the vulnerability: no later change would be past it.
	now := time.Now().UTC().Add(24 * time.Hour).Format("2006-01-02T15:04:05")
	f := nvdRow{cve: i.ID, modified: min(i.LastModified, now), rejected: i.VulnStatus == "Rejected"}
	if f.rejected {
		return f
	}
	rules := i.cpeRules()
	if len(i.Configurations) == 0 {
		rules = i.vendorRules()
	}
	f.ranges = make([]rangesOf, 0, len(rules))
	for k, rs := range rules {
		f.ranges = append(f.ranges, rangesOf{k, c.ranges(rs)})
	}
	base, ver, vector := i.cvss()
	desc := ""
	for _, d := range i.Descriptions {
		if d.Lang == "en" {
			desc = strings.Join(strings.Fields(d.Value), " ")
			break
		}
	}
	f.values = []any{i.ID, base, ver, day(i.Published), i.ssvc("exploitation"), vector, i.cwe(), i.VulnStatus,
		f.modified, c.detail(desc, i.refs()), i.ssvc("automatable"), i.ssvc("technicalImpact")}
	return f
}

// day of a date with a time. What cannot be understood is left empty.
func day(s string) string { return dates.O(s[:min(len(s), 10)], "", "") }

// score tells whether a CVSS is possible: not negative, not above 10, not NaN.
func score(n float64) bool { return n >= 0 && n <= 10 }
