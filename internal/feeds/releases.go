package feeds

import (
	"context"
	"encoding/json"
	"regexp"

	"github.com/vcarulla/sugaar/internal/version"
)

// releasesAddress lists the published versions of Sugaar. The request says nothing about this installation, not
// even its version: they are compared here.
const releasesAddress = "https://api.github.com/repos/vcarulla/sugaar/releases?per_page=30"

// Release is a published version of Sugaar.
type Release struct {
	Version  string `json:"version"`
	Security bool   `json:"security"` // its notes have a "Security" section, as in Keep a Changelog
}

var securitySection = regexp.MustCompile(`(?m)^#{1,6} Security\b`)

// Releases asks once, without insisting: it can wait until tomorrow.
func Releases(ctx context.Context) ([]Release, error) {
	b, _, err := try(context.WithValue(ctx, capKey{}, int64(4<<20)), releasesAddress)
	if err != nil {
		return nil, err
	}
	return readReleases(b)
}

func readReleases(b []byte) ([]Release, error) {
	var published []struct {
		Tag        string `json:"tag_name"`
		Body       string
		Draft      bool
		Prerelease bool
	}
	if err := json.Unmarshal(b, &published); err != nil {
		return nil, err
	}
	rs := []Release{}
	for _, p := range published {
		if v, ok := version.ReadRelease(p.Tag); ok && !p.Draft && !p.Prerelease {
			rs = append(rs, Release{v.String(), securitySection.MatchString(p.Body)})
		}
	}
	return rs, nil
}
