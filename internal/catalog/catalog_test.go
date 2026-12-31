package catalog

import (
	"strings"
	"testing"
)

func TestReadRejects(t *testing.T) {
	for _, bad := range []string{`{"A B":{}}`, `{"a":{"cpes":["no-colon"]}}`, `{"a":{"vendor":["core"]}}`, `{"a":{"other":1}}`} {
		if _, err := Read([]byte(bad)); err == nil {
			t.Error("accepted", bad)
		}
	}
	if m, err := Read([]byte(`{"a":{"cpes":["x:a"],"search":"A","vendor":["a"]}}`)); err != nil || len(m) != 1 {
		t.Error(m, err)
	}
	if Has("emby") || !Has("traefik") {
		t.Error("the general catalog must not carry the products of one particular home")
	}
}

// Every program in the list points to a product that can be saved.
func TestPrograms(t *testing.T) {
	for id, p := range programs {
		if p != "" && !Valid(p) || strings.Contains(p, ":") && ByCPE(p) != "" {
			t.Errorf("%s: %s, in the catalog %q", id, p, ByCPE(p))
		}
	}
}
