package feeds

import (
	"slices"
	"testing"
)

func TestReadReleases(t *testing.T) {
	rs, err := readReleases([]byte(`[{"tag_name":"v0.3.0-rc1","prerelease":true},{"tag_name":"v0.2.0","draft":true},
		{"tag_name":"v0.1.4","body":"New.\r\n\r\n### Security\r\n- A fix."},{"tag_name":"v0.1.3","body":"It talks about Security in passing."},
		{"tag_name":"<script>","body":"## Security"},{"tag_name":"v9.9"}]`))
	if want := []Release{{"0.1.4", true}, {"0.1.3", false}}; err != nil || !slices.Equal(rs, want) {
		t.Error(rs, err)
	}
	for _, bad := range []string{"", "<html>", `{"message":"rate limit"}`, `[{"tag_name":5}]`} {
		if _, err := readReleases([]byte(bad)); err == nil {
			t.Error("accepted", bad)
		}
	}
}
