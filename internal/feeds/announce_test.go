package feeds

import (
	"testing"

	"github.com/vcarulla/sugaar/internal/msg"
)

func TestAnnounce(t *testing.T) {
	named := func(s string) msg.M { return msg.T("Now: {source}.", "source", s) }
	for key, wanted := range map[string]msg.M{"nvd": named("NVD"), "eol": named("endoflife.date"), "pkg:windows": named("Microsoft"),
		"pkg:ubuntu:24.04": named("Ubuntu"), "custom:7": named("My team"), "index": msg.T("Now: preparing the list of products.")} {
		if x := announce(key, []Custom{{ID: 7, Name: "My team"}}); x.In(nil) != wanted.In(nil) {
			t.Error(key, x)
		}
	}
}
