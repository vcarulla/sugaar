// Package version compares product versions and decides whether a rule covers them.
package version

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// Rule is an affected range, in the format NVD uses. Empty means no limit.
type Rule struct {
	CVE, CPE, Version, Patch, Edition string
	FromInc, FromExc, ToInc, ToExc    string
	Systems                           string // "macos,windows": when missing, it applies to all
}

// En tells whether the rule applies on an operating system. If the system is not known, it does.
func (r Rule) En(system string) bool {
	return system == "" || r.Systems == "" || slices.Contains(strings.Split(r.Systems, ","), system)
}

var (
	numbered = regexp.MustCompile(`^[vV]?\d`)
	commit   = regexp.MustCompile(`^\d[0-9a-f]*[a-f][0-9a-f]*$`)
)

// Installable tells whether a limit can be shown as the version to update to. Some notices give the
// name of another component's release (r27), a code commit (f0078ae) or a date.
func Installable(limit, v string) bool {
	return !numbered.MatchString(v) || numbered.MatchString(limit) && !(len(limit) >= 7 && commit.MatchString(limit)) && (isDate(v) || !isDate(limit))
}

// Certainty that a rule covers a version.
type Certainty int

const (
	No Certainty = iota
	Probable
	Confirmed
)

var (
	// 2025-01-13, 20250113 or 16d1c045924fc6d4
	unordered   = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}|20\d{6}|[0-9a-f]{12,40})$`)
	hash        = regexp.MustCompile(`^[0-9a-f]*[a-f][0-9a-f]*$`)
	withDate    = regexp.MustCompile(`^20\d{2}-\d{2}-\d{2}`)
	withLetter  = regexp.MustCompile(`^([a-z][a-z _.-]*)\d`)
	number      = regexp.MustCompile(`\d+`)
	preliminary = regexp.MustCompile(`(?i)(alpha|beta|rc|preview|milestone|m)\.?(\d*)`)
	java8       = regexp.MustCompile(`^(?:1\.)?([5-8])(?:\.0)?(?:[_u](\d+))?$`)
	javaPatch   = regexp.MustCompile(`^update_?(\d+)`)
)

// key can be sorted. Numbers stay as text, so no version, however long, overflows or breaks
// the calculation.
type key struct {
	nums []string
	pre  string // number of the prerelease
	end  bool   // final release
}

// numbers compares two unsigned integers of any length.
func numbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

// split takes off the leading letters, which name the product line: X14.3 is ("x", "14.3").
func split(v string) (line, rest string) {
	v = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(v), `\`, ""))
	if v == "" || v[0] < 'a' || v[0] > 'z' || unordered.MatchString(v) {
		return "", v
	}
	m := withLetter.FindStringSubmatch(v)
	if m == nil {
		return "", strings.TrimLeft(v, "v")
	}
	line = strings.TrimRight(m[1], " _.-")
	if line == "v" || line == "view" || line == "version" {
		line = ""
	}
	return line, v[len(m[1]):]
}

// special tells whether every number counts in that version: X14.3, r44p1, 15.2(7)E3.
func special(v string) bool {
	line, rest := split(v)
	return line != "" || strings.Contains(rest, "(")
}

// Line is the letters a version starts with: "x" in X14.3. Empty if it starts with a number.
func Line(v string) string {
	l, _ := split(v)
	return l
}

func isHash(v string) bool { return len(v) >= 12 && unordered.MatchString(v) && hash.MatchString(v) }
func isDate(v string) bool {
	_, v = split(v)
	return unordered.MatchString(v) || withDate.MatchString(v)
}

// parseAll takes every number, not only the leading ones.
func parseAll(v string) key {
	_, v = split(v)
	k := key{end: true}
	if m := preliminary.FindStringSubmatchIndex(v); m != nil {
		k.end, k.pre, v = false, v[m[4]:m[5]], v[:m[0]]
	}
	k.nums = noZeros(number.FindAllString(v, -1))
	return k
}

// 1.2 and 1.2.0 are the same.
func noZeros(nums []string) []string {
	for len(nums) > 0 && strings.Trim(nums[len(nums)-1], "0") == "" {
		nums = nums[:len(nums)-1]
	}
	return nums
}

func parse(v string) key {
	v = strings.TrimLeft(strings.ToLower(strings.TrimSpace(v)), "v")
	if withDate.MatchString(v) {
		return key{nums: noZeros(number.FindAllString(v, -1)), end: true}
	}
	end := strings.IndexFunc(v, func(r rune) bool { return r != '.' && (r < '0' || r > '9') })
	if end < 0 {
		end = len(v)
	}
	k := key{end: true}
	for n := range strings.SplitSeq(v[:end], ".") {
		if n != "" {
			k.nums = append(k.nums, n)
		}
	}
	k.nums = noZeros(k.nums)
	if m := preliminary.FindStringSubmatch(v[end:]); m != nil {
		k.end, k.pre = false, m[2]
	}
	return k
}

// parseJava unifies 1.8.0_312, 8u312 and (1.8.0, update312).
func parseJava(v, patch string) key {
	m := java8.FindStringSubmatch(strings.ToLower(strings.TrimSpace(v)))
	if m == nil {
		return parse(v)
	}
	u := m[2]
	if u == "" {
		u = "0"
		if p := javaPatch.FindStringSubmatch(patch); p != nil {
			u = p[1]
		}
	}
	return key{nums: []string{m[1], u}, end: true}
}

func (a key) compare(b key) int {
	if c := slices.CompareFunc(a.nums, b.nums, numbers); c != 0 {
		return c
	}
	if a.end != b.end {
		if a.end {
			return 1
		}
		return -1
	}
	return numbers(a.pre, b.pre)
}

// Compare returns -1, 0 or 1. A prerelease is lower than its final version.
func Compare(a, b string, java bool) int {
	if java {
		return parseJava(a, "").compare(parseJava(b, ""))
	}
	if special(a) || special(b) {
		return parseAll(a).compare(parseAll(b))
	}
	return parse(a).compare(parse(b))
}

// Affects tells whether the rule covers the version.
func Affects(v string, r Rule, java bool) Certainty {
	if r.Version == "-" {
		return No
	}
	if r.Version == "*" && r.FromInc+r.FromExc+r.ToInc+r.ToExc == "" {
		return Probable // NVD says "all versions"
	}
	line, rest := split(v)
	all := !java && (line != "" || strings.Contains(rest+r.Version+r.ToInc+r.ToExc, "("))
	read := parse
	if java {
		read = func(s string) key { return parseJava(s, "") }
	} else if all {
		read = parseAll
	}
	k := read(v)
	if r.Version == "*" {
		// A date, a commit or another version line cannot be compared: it stays as probable.
		comparable := func(limit string) bool {
			other, _ := split(limit)
			return (other == "" || other == line) && !isHash(limit) && !isHash(rest) && (isDate(v) || !isDate(limit))
		}
		doubtful := false
		for _, x := range []struct {
			limit   string
			outside func(int) bool
		}{
			{r.FromInc, func(c int) bool { return c < 0 }}, {r.FromExc, func(c int) bool { return c <= 0 }},
			{r.ToInc, func(c int) bool { return c > 0 }}, {r.ToExc, func(c int) bool { return c >= 0 }},
		} {
			if x.limit == "" {
				continue
			}
			if !comparable(x.limit) {
				doubtful = true
			} else if x.outside(k.compare(read(x.limit))) {
				return No
			}
		}
		if doubtful {
			return Probable
		}
		return Confirmed
	}
	if java {
		other := parseJava(r.Version, r.Patch)
		c := k.compare(other)
		if c == 0 {
			return Confirmed
		}
		// Oracle only publishes the last vulnerable version of each branch.
		if r.CPE == "oracle:jdk" && c < 0 && len(k.nums) > 0 && len(other.nums) > 0 &&
			numbers(k.nums[0], other.nums[0]) == 0 {
			return Probable
		}
		return No
	}
	text := r.Version
	if r.Patch != "" && r.Patch != "*" && r.Patch != "-" {
		text += "-" + r.Patch
	}
	if all {
		other, own := split(text)
		if (other == "" || other == line) && (own == rest || (digitsOnly(own) && digitsOnly(rest) && k.compare(read(text)) == 0)) {
			return Confirmed
		}
		return No
	}
	if k.compare(parse(text)) == 0 {
		return Confirmed
	}
	return No
}

func digitsOnly(v string) bool { return strings.Trim(v, "0123456789.") == "" }
