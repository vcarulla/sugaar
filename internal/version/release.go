package version

import (
	"cmp"
	"fmt"
	"regexp"
	"strconv"
)

// Release is a version of Sugaar: major, minor and patch.
type Release [3]int

var releaseShape = regexp.MustCompile(`^v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})$`)

// ReadRelease understands "0.1.2" and "v0.1.2", and nothing else.
func ReadRelease(s string) (r Release, ok bool) {
	p := releaseShape.FindStringSubmatch(s)
	if p == nil {
		return r, false
	}
	for i := range r {
		r[i], _ = strconv.Atoi(p[i+1]) // the shape allows only short numbers
	}
	return r, true
}

func (r Release) String() string { return fmt.Sprintf("%d.%d.%d", r[0], r[1], r[2]) }

func (r Release) Compare(o Release) int {
	return cmp.Or(cmp.Compare(r[0], o[0]), cmp.Compare(r[1], o[1]), cmp.Compare(r[2], o[2]))
}

// Big tells whether going from one to the other is a big change. While it is 0.x, the second number says it.
func (r Release) Big(to Release) bool {
	return to[0] > r[0] || r[0] == 0 && to[0] == 0 && to[1] > r[1]
}
