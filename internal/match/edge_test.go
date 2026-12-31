package match

import "testing"

func TestOldEdge(t *testing.T) {
	old := Finding{Product: "edge", Version: "159.0.1", Certainty: "probable", Published: "2017-02-26"}
	change := func(f func(*Finding)) *Finding { h := old; f(&h); return &h }
	if !old.oldEdge() {
		t.Error("the one of the previous program stays")
	}
	for name, h := range map[string]*Finding{
		"old version":   change(func(h *Finding) { h.Version = "44.18362" }),
		"other product": change(func(h *Finding) { h.Product = "a:google:chrome" }),
		"with a fix":    change(func(h *Finding) { h.Fixed = "160" }),
		"with a limit":  change(func(h *Finding) { h.Latest = "160" }),
		"recent":        change(func(h *Finding) { h.Published = "2021-03-10" }),
		"no date":       change(func(h *Finding) { h.Published = "" }),
		"confirmed":     change(func(h *Finding) { h.Certainty = "confirmed" }),
	} {
		if h.oldEdge() {
			t.Error(name)
		}
	}
}
