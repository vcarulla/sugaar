package match

import (
	"testing"

	"github.com/vcarulla/sugaar/internal/model"
)

func TestDecide(t *testing.T) {
	const all = `{"exploited":true,"exposed":["redis|web"]}`
	for name, c := range map[string]struct {
		host, kev, expo, expires, view, by string
		decided                            bool
	}{
		"valid":                       {host: "web", decided: true},
		"uppercase":                   {host: "WEB", decided: true},
		"all":                         {host: "*", decided: true},
		"a similar name":              {host: "we"},
		"exploited":                   {host: "web", kev: "2026-01-01", by: "it is now known to be exploited"},
		"exposed":                     {host: "web", expo: "internet", by: "the host is exposed to the internet"},
		"expires today":               {host: "web", expires: "2026-06-01", decided: true},
		"expired":                     {host: "web", expires: "2026-05-31", by: "the decision expired"},
		"already known":               {host: "web", kev: "2026-01-01", expo: "internet", view: all, decided: true},
		"expired and exploited":       {host: "web", kev: "x", expires: "2026-05-31", by: "it is now known to be exploited and the decision expired"},
		"all, and another is exposed": {host: "*", expo: "internet", view: `{"exploited":true,"exposed":["redis|other"]}`, by: "the host is exposed to the internet"},
	} {
		h := Finding{CVE: "CVE-2026-0001", Kind: "product", Product: "redis", Component: "web", KEV: c.kev, Exposure: c.expo}
		h.decide([]model.Decision{{ID: 7, CVE: "CVE-2026-0001", Component: c.host, State: "mitigated", Reason: "m", Expires: c.expires, View: c.view}}, "2026-06-01")
		by := ""
		if h.Reopened != nil {
			by = h.Reopened.By.String()
		}
		if (h.Decision != "") != c.decided || by != c.by {
			t.Errorf("%s: %q %q", name, h.Decision, by)
		}
	}
	// A decision in force for the host beats the general one that was reopened.
	h := Finding{CVE: "CVE-2026-0001", Component: "web", KEV: "x"}
	h.decide([]model.Decision{{CVE: "CVE-2026-0001", Component: "*", State: "not_applicable"}, {CVE: "CVE-2026-0001", Component: "web", State: "mitigated", View: all}}, "2026-06-01")
	if h.Decision != "mitigated: " || h.Reopened != nil {
		t.Error(h.Decision, h.Reopened)
	}
}
