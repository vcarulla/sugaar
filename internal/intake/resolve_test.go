package intake

import (
	"strings"
	"testing"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/report"
)

func TestResolve(t *testing.T) {
	catalog.Add(map[string]catalog.Product{"mine": {Images: []string{"home/mine"}}, "redis": {Images: []string{"other/redis"}},
		"odd": {Images: []string{"home/odd"}, Command: "x"}})
	defer catalog.Add(nil)
	if !catalog.Of("mine").Own || catalog.Of("redis").Own || catalog.ByImage("other/redis") != "" {
		t.Error("a custom product must not override a general one")
	}
	i := report.Report{Products: []report.Product{{Origin: "docker/redis", Name: "redis", Version: "8.0"}, {Origin: "docker/home/mine#b", Version: "1.2", Active: true},
		{Origin: "docker/home/odd", Version: "3"}, {Origin: "docker/nobody/x", Version: "1", Active: true}, {Origin: "docker/nobody/stopped"}}}
	if err := Resolve(t.Context(), nil, &i, nil); err != nil {
		t.Fatal(err)
	}
	s := ""
	for _, p := range i.Products {
		s += p.Name + "=" + p.Version + " "
	}
	if s != "redis=8.0 mine=1.2 odd= " || strings.Join(i.Uncatalogued, ",") != "nobody/x" {
		t.Error(s, i.Uncatalogued)
	}
}

func TestTrim(t *testing.T) {
	if trim("a:fortinet:forticlient", "7.4.7.1928") != "7.4.7" || trim("a:microsoft:teams", "1.00.626463") != "1.6.00.26463" || trim("x", "1.2.3.4") != "1.2.3.4" {
		t.Error("trim")
	}
}
