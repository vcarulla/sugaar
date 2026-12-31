package feeds

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vcarulla/sugaar/internal/msg"
)

type fakeNVD struct {
	files    map[string]string // name without prefix -> JSON
	date     map[string]time.Time
	requests []string
	breakIt  string
	mu       sync.Mutex
}

func (f *fakeNVD) fetch(_ context.Context, d string) ([]byte, error) {
	n := strings.TrimPrefix(path.Base(d), "nvdcve-2.0-")
	f.mu.Lock()
	f.requests = append(f.requests, n)
	f.mu.Unlock()
	if a, ok := strings.CutSuffix(n, ".meta"); ok {
		c, has := f.files[a]
		if !has {
			return nil, errMissing
		}
		return fmt.Appendf(nil, "lastModifiedDate:%s\r\nsize:1\r\nsha256:%X\r\n", f.date[a].Format(time.RFC3339), sha256.Sum256([]byte(c))), nil
	}
	a := strings.TrimSuffix(n, ".json.gz")
	c := f.files[a]
	if a == f.breakIt {
		c += " "
	}
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	z.Write([]byte(c))
	z.Close()
	return b.Bytes(), nil
}

func feed(cves ...string) string {
	return fmt.Sprintf(`{"resultsPerPage":%d,"totalResults":%[1]d,"format":"NVD_CVE","vulnerabilities":[%s]}`, len(cves), strings.Join(cves, ","))
}

func vuln(id, modified, state, limit string) string {
	return fmt.Sprintf(`{"cve":{"id":%q,"published":"2025-01-02T00:00:00","lastModified":%q,"vulnStatus":%q,
	"descriptions":[{"lang":"en","value":"A flaw in  Test"}],"references":[{"url":"https://example.test/a"},{"url":"javascript:1"}],
	"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:home:test:*:*:*:*:*:*:*:*","versionEndExcluding":%q},
	{"vulnerable":false,"criteria":"cpe:2.3:o:home:system:*:*:*:*:*:*:*:*"}]}]}]}}`, id, modified, state, limit)
}

func TestFullNVDAndChanges(t *testing.T) {
	b, ctx := fresh(t), t.Context()
	today := time.Now().UTC().Truncate(time.Second).Add(-40 * 24 * time.Hour) // a month goes by later
	f := &fakeNVD{files: map[string]string{}, date: map[string]time.Time{}}
	before := fetch
	fetch = func(ctx context.Context, d string) ([]byte, error) { return f.fetch(ctx, d) }
	defer func() { fetch = before }()
	thisYear := fmt.Sprint(time.Now().UTC().Year())
	for _, a := range years() {
		f.files[a], f.date[a] = feed(), today
	}
	delete(f.files, thisYear) // as on January 1
	f.files["2024"] = feed(vuln("CVE-2024-0001", "2025-01-01T00:00:00.000", "Analyzed", "2.0"),
		vuln("CVE-2024-0002", "2025-01-01T00:00:00.000", "Analyzed", "3.0"),
		vuln("CVE-2024-0003", "2025-01-01T00:00:00.000", "Rejected", "3.0"))
	f.files["modified"], f.date["modified"] = feed(vuln("CVE-2024-0001", "2025-02-01T00:00:00.000", "Modified", "2.5")), today

	run := func(wanted int) {
		t.Helper()
		f.requests = nil
		if n, err := updateNVD(ctx, b, func(msg.M) {}); err != nil || n != wanted {
			t.Fatal(n, err)
		}
	}
	state := func() string {
		t.Helper()
		rows, err := b.Query("SELECT c.cve, p.part||':'||p.vendor||':'||p.name, r.ranges, c.detail FROM cve c JOIN rule r USING(cve) JOIN product p ON p.id=r.product ORDER BY 1")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		s := ""
		for rows.Next() {
			var cve, p string
			var r, d []byte
			if err := rows.Scan(&cve, &p, &r, &d); err != nil {
				t.Fatal(err)
			}
			rs, err := Ranges(r, cve, p)
			desc, refs, err2 := Detail(d)
			if err != nil || err2 != nil || desc != "A flaw in Test" || refs != `[["https://example.test/a",[]]]` {
				t.Fatal(err, err2, desc, refs)
			}
			s += fmt.Sprintf("%s %s <%s;", cve, p, rs[0].ToExc)
		}
		return s
	}
	run(3) // two new ones and a change
	const wanted = "CVE-2024-0001 a:home:test <2.5;CVE-2024-0002 a:home:test <3.0;"
	if e := state(); e != wanted {
		t.Fatal(e)
	}
	run(0)
	if !slices.Equal(f.requests, []string{"modified.meta"}) {
		t.Error("without changes it had nothing else to download:", f.requests)
	}
	// Two hours later: one is rejected.
	f.files["modified"], f.date["modified"] = feed(vuln("CVE-2024-0002", "2025-03-01T00:00:00.000", "Rejected", "3.0")), today.Add(2*time.Hour)
	run(0)
	if e := state(); e != "CVE-2024-0001 a:home:test <2.5;" || len(f.requests) != 2 {
		t.Error(e, f.requests)
	}
	// It was off for a month: it checks every year and downloads only the one that changed.
	f.files["2023"] = feed(vuln("CVE-2023-0009", "2025-04-01T00:00:00.000", "Analyzed", "9.0"))
	f.date["modified"] = today.Add(30 * 24 * time.Hour)
	run(1)
	if !slices.Contains(f.requests, "2023.json.gz") || slices.Contains(f.requests, "2024.json.gz") {
		t.Error(f.requests)
	}
	// An altered file is not stored.
	f.files["modified"], f.date["modified"] = feed(vuln("CVE-2024-0007", "2025-05-01T00:00:00.000", "Analyzed", "1.0")), today.Add(31*24*time.Hour)
	f.breakIt = "modified"
	if _, err := updateNVD(ctx, b, func(msg.M) {}); err == nil || strings.Contains(state(), "0007") {
		t.Error("accepted a file that does not match its checksum", err)
	}
	f.breakIt, f.date["modified"] = "", time.Now().Add(72*time.Hour)
	if _, err := updateNVD(ctx, b, func(msg.M) {}); err == nil {
		t.Error("accepted a date in the future")
	}
	if n, err := countProducts(ctx, b); err != nil || n != 1 {
		t.Error(n, err)
	}
}
