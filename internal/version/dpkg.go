package version

import (
	"cmp"
	"strings"
)

func digit(c byte) bool { return c >= '0' && c <= '9' }

// weight of a non-digit: ~ sorts before the end, then letters, then the rest.
func weight(s string) int {
	switch {
	case s == "" || digit(s[0]):
		return 0
	case s[0] == '~':
		return -1
	case s[0]|0x20 >= 'a' && s[0]|0x20 <= 'z':
		return int(s[0])
	}
	return int(s[0]) + 256
}

func dpkgPart(a, b string) int {
	for a != "" || b != "" {
		for (a != "" && !digit(a[0])) || (b != "" && !digit(b[0])) {
			if c := cmp.Compare(weight(a), weight(b)); c != 0 {
				return c
			}
			a, b = a[1:], b[1:]
		}
		var x, y string
		x, a = cutNumber(a)
		y, b = cutNumber(b)
		if c := numbers(x, y); c != 0 {
			return c
		}
	}
	return 0
}

func cutNumber(s string) (string, string) {
	i := 0
	for i < len(s) && digit(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

// CompareDpkg sorts like `dpkg --compare-versions`.
func CompareDpkg(a, b string) int {
	ea, va, ra := splitDpkg(a)
	eb, vb, rb := splitDpkg(b)
	return cmp.Or(numbers(ea, eb), dpkgPart(va, vb), dpkgPart(ra, rb))
}

func splitDpkg(v string) (epoch, base, revision string) {
	if i := strings.LastIndexByte(v, ':'); i >= 0 {
		epoch, v = v[:i], v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, "0"
}
