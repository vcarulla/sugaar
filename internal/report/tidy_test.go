package report

import (
	"strings"
	"testing"
)

func TestAnOddLabelDoesNotStopTheReport(t *testing.T) {
	i := &Report{Schema: Schema, Agent: "x", Platform: "x", Products: []Product{
		{Origin: "docker/redis", Name: "redis", Version: "1." + strings.Repeat("9", 200), Active: true},
		{Origin: "app/com.x", Title: strings.Repeat("x", 300), Version: "2.0", Active: true},
		{Origin: "docker/traefik", Name: "traefik", Version: "3.1.0", Active: true}}}
	if i.Validate() == nil {
		t.Fatal("the server accepts them")
	}
	i.tidy()
	if err := i.Validate(); err != nil {
		t.Fatal(err)
	}
	if i.Products[0].Version != "" || i.Products[1].Title != "" || i.Products[2].Version != "3.1.0" {
		t.Fatal(i.Products)
	}
}
