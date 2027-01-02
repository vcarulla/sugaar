package version

import "runtime/debug"

// Revision is the commit this program was built from. Empty if it is not known.
func Revision() string {
	if i, ok := debug.ReadBuildInfo(); ok {
		for _, s := range i.Settings {
			if s.Key == "vcs.revision" {
				return s.Value[:min(len(s.Value), 12)]
			}
		}
	}
	return ""
}
