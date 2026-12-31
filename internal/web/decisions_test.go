package web

import (
	"strings"
	"testing"
)

func TestDecisionIsReviewed(t *testing.T) {
	c := startTest(t)
	c.enrolled()
	row := `{"row":{"cve":"CVE-2026-0001","component":"h1","state":"mitigated","reason":"x","date":"2026-01-01","expires":""}}`
	c.expect(400, "POST", "/api/decisions", row)
	c.expect(400, "POST", "/api/decisions", strings.Replace(row, `"expires":""`, `"expires":"2025-01-01"`, 1))
	c.expect(400, "POST", "/api/decisions", strings.Replace(row, `"expires":""`, `"expires":"`+inSixMonths+`","view":"no"`, 1))
	c.expect(200, "POST", "/api/decisions", strings.Replace(row, `"expires":""`, `"expires":"`+inSixMonths+`"`, 1))
	batch := `{"action":"decide","state":"accepted","reason":"y","date":"2026-01-01","expires":"` + inSixMonths + `","selected":[{"cve":"CVE-2026-0001","component":"H1","view":"{\"exploited\":true}"}]}`
	for range 2 { // the situation changed: it replaces the previous one, without a duplicate
		ds := c.expect(200, "POST", "/api/decisions/batch", batch)["decisions"].([]any)
		if d := ds[0].(map[string]any); len(ds) != 1 || d["reason"] != "y" || d["view"] != `{"exploited":true,"exposed":null}` {
			t.Fatal(ds)
		}
	}
}
