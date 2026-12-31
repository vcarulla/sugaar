package match

import "testing"

func TestGroupsKeepTheirOrder(t *testing.T) {
	// The same product with another exposure ties in everything else.
	var hs []*Finding
	for _, e := range []string{"unknown", "internet", "internal"} {
		hs = append(hs, &Finding{CVE: "CVE-2026-0001", Kind: "product", Product: "redis", Version: "7.0", Component: "web", Exposure: e, Priority: 2})
	}
	for range 50 {
		gs := GroupFindings(hs)
		if len(gs) != 3 || gs[0].Exposure != "internal" || gs[1].Exposure != "internet" || gs[2].Exposure != "unknown" {
			t.Fatalf("%+v", gs)
		}
	}
}
