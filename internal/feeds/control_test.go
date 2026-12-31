package feeds

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/version"
)

func kevOf(n, from int) []byte {
	type v struct{ CveID, DateAdded string }
	xs := []v{}
	for i := range n {
		xs = append(xs, v{fmt.Sprintf("CVE-2020-%05d", from+i), "2026-01-01"})
	}
	b, _ := json.Marshal(map[string]any{"catalogVersion": "2026.12.30", "vulnerabilities": xs})
	return b
}

func TestHaltsAbruptChanges(t *testing.T) {
	b := openBase(t)
	previous := fetch
	defer func() { fetch = previous }()
	var kev []byte
	requests := 0
	fetch = func(_ context.Context, d string) ([]byte, error) {
		if strings.Contains(d, "known_exploited") {
			requests++
			return kev, nil
		}
		return nil, errMissing
	}
	run := func(p Request) {
		t.Helper()
		p.Notify, p.Progress = func(msg.M) {}, func(int, int) {}
		if _, err := Update(t.Context(), b, p); err != nil {
			t.Fatal(err)
		}
	}
	rows := func() (n int) {
		n, err := count(t.Context(), b, "SELECT count(*) FROM kev")
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	problem := func() string {
		m, err := Problems(t.Context(), b)
		if err != nil {
			t.Fatal(err)
		}
		return m["kev"].Result
	}
	kev = kevOf(2000, 0)
	run(Request{})
	kev = kevOf(1995, 0) // withdrawing a few is normal
	run(Request{Force: true})
	if rows() != 1995 || problem() != "" {
		t.Fatal(rows(), problem())
	}
	kev = kevOf(1800, 0)
	run(Request{Force: true})
	if rows() != 1995 || problem() != "halted" {
		t.Fatal("it had to keep the previous one:", rows(), problem())
	}
	if err := Expire(t.Context(), b, "kev"); err != nil {
		t.Fatal(err)
	}
	before := requests
	run(Request{})
	if requests != before {
		t.Error("it downloaded the halted file again without waiting")
	}
	reviewed, _ := Problems(t.Context(), b)
	kev = kevOf(1500, 0) // it is changed between someone reviewing and accepting it
	run(Request{Accept: []string{reviewed["kev"].Halted[0].Fingerprint}})
	if rows() != 1995 || problem() != "halted" {
		t.Fatal("it accepted a file other than the reviewed one:", rows())
	}
	kev = kevOf(1800, 0)
	run(Request{Force: true})
	reviewed, _ = Problems(t.Context(), b)
	run(Request{Accept: []string{reviewed["kev"].Halted[0].Fingerprint}})
	if rows() != 1800 || problem() != "" {
		t.Fatal(rows(), problem())
	}
	h, err := History(t.Context(), b, 100)
	n := 0
	for _, x := range h {
		if x.Source == "kev" {
			n++
			if len(x.Fingerprint) != 64 || x.Size == 0 || x.Address == "" {
				t.Errorf("%+v", x)
			}
		}
	}
	if err != nil || n != 6 {
		t.Errorf("%d records: %v", n, err)
	}
	run(Request{Force: true})
	if h2, _ := History(t.Context(), b, 100); len(h2) != len(h) {
		t.Error("it recorded an identical download")
	}
}

func TestDisableAndChangeAddress(t *testing.T) {
	b := openBase(t)
	previous := fetch
	defer func() { fetch = previous }()
	requested := []string{}
	fetch = func(_ context.Context, d string) ([]byte, error) {
		requested = append(requested, d)
		if strings.HasSuffix(d, "/kev.json") || strings.Contains(d, "known_exploited") {
			return kevOf(1500, 0), nil
		}
		return nil, errMissing
	}
	p := Request{Notify: func(msg.M) {}, Progress: func(int, int) {}, Force: true}
	if _, err := Update(t.Context(), b, p); err != nil {
		t.Fatal(err)
	}
	if err := SaveSetting(t.Context(), b, "kev", Setting{Disabled: true}); err != nil {
		t.Fatal(err)
	}
	requested = nil
	if _, err := Update(t.Context(), b, p); err != nil {
		t.Fatal(err)
	}
	if n, _ := count(t.Context(), b, "SELECT count(*) FROM kev"); n != 0 || strings.Contains(strings.Join(requested, " "), "known_exploited") {
		t.Error("a source that is off is not downloaded and has no effect:", n, requested)
	}
	if err := SaveSetting(t.Context(), b, "kev", Setting{Address: "https://mirror.test/kev.json"}); err != nil {
		t.Fatal(err)
	}
	requested = nil
	if _, err := Update(t.Context(), b, p); err != nil {
		t.Fatal(err)
	}
	if n, _ := count(t.Context(), b, "SELECT count(*) FROM kev"); n != 1500 || requested[0] != "https://mirror.test/kev.json" {
		t.Error(n, requested)
	}
	for _, x := range []struct{ id, dir string }{{"kev", "http://mirror.test/kev.json"}, {"kev", "file:///etc/passwd"}, {"kev", "https://u:p@mirror.test/a"},
		{"kev", "https://"}, {"nvd", "https://mirror.test/nvd"}, {"nvd", "https://mirror.test/nvd/?a=1"}, {"other", ""}} {
		err := SaveSetting(t.Context(), b, x.id, Setting{Address: x.dir})
		if _, ok := msg.For(err); !ok {
			t.Errorf("accepted %v: %v", x, err)
		}
	}
	for _, o := range Officials {
		if err := ValidateAddress(o.Address, o.Folder); err != nil {
			t.Error(o.ID, err)
		}
		if err := Remove(t.Context(), b, o.ID); err != nil {
			t.Error(o.ID, err)
		}
	}
}

func TestRedirects(t *testing.T) {
	request := func(d string) *http.Request {
		u, _ := url.Parse(d)
		return &http.Request{URL: u}
	}
	origin := []*http.Request{request("https://a.test/x")}
	if err := redirect(request("https://a.test/y"), origin); err != nil {
		t.Error(err)
	}
	for _, d := range []string{"http://a.test/y", "https://b.test/x", "https://a.test:444/x", "https://a.test.b.test/x"} {
		if redirect(request(d), origin) == nil {
			t.Error("followed", d)
		}
	}
	if _, final, err := try(t.Context(), "http://a.test/x"); err == nil || !final {
		t.Error("downloaded without encryption")
	}
}

func TestContradictions(t *testing.T) {
	b := openBase(t)
	if _, err := LoadKEV(t.Context(), b, kevOf(1000, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Sources.ExecContext(t.Context(), "INSERT INTO meta VALUES('nvd', '2026-12-29T00:00:00Z', 1)"); err != nil {
		t.Fatal(err)
	}
	missing, err := Missing(t.Context(), b)
	if err != nil {
		t.Fatal(err)
	}
	xs, err := Contradictions(t.Context(), b, missing, time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC))
	if err != nil || len(xs) != 1 || !strings.Contains(xs[0].String(), "1000 vulnerabilities") {
		t.Error(xs, err)
	}
	if xs, _ = Contradictions(t.Context(), b, missing, time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)); len(xs) != 3 {
		t.Error("it had to warn that the lists are old:", xs)
	}
}

// The success of one Debian version, or a later error, does not hide what is halted.
func TestNothingHidesHalted(t *testing.T) {
	b := openBase(t)
	x, y := file{address: "https://a.test/x", fingerprint: "abc", size: 1}, file{address: "https://a.test/y", fingerprint: "def", size: 1}
	run := func(task string, used []file, halted []abrupt, failure error) Problem {
		t.Helper()
		c := &control{}
		c.start("debian", task)
		c.used, c.halted = used, halted
		if err := record(t.Context(), b, c, failure); err != nil {
			t.Fatal(err)
		}
		m, err := Problems(t.Context(), b)
		if err != nil {
			t.Fatal(err)
		}
		return m["debian"]
	}
	two := []abrupt{{[]msg.M{msg.Text("one")}, x}, {[]msg.M{msg.Text("other")}, y}}
	if p := run("pkg:debian:12", nil, two, errors.Join(two[0].err(), two[1].err())); len(p.Halted) != 2 || p.Result != "halted" {
		t.Error("it had to record both:", p)
	}
	if p := run("pkg:debian:13", []file{x}, nil, nil); len(p.Halted) != 2 {
		t.Error(p)
	}
	if p := run("pkg:debian:12", nil, nil, errors.New("no network")); p.Result != "halted" || len(p.Halted) != 2 {
		t.Error(p)
	}
	if p := run("pkg:debian:12", []file{x}, nil, errors.New("no network")); len(p.Halted) != 1 || p.Halted[0].Fingerprint != "def" {
		t.Error("accepting one does not accept the other:", p)
	}
	if p := run("pkg:debian:12", nil, nil, nil); p.Result != "" {
		t.Error("a solved problem stayed marked:", p)
	}
}

func TestChangedSite(t *testing.T) {
	b := openBase(t)
	for _, s := range []string{"INSERT INTO cve VALUES('CVE-2026-0001', 9, '', '', '', '', '', '', '2099-01-01', x'', '', '')",
		"INSERT INTO meta VALUES('nvd', 'x', 1), ('nvd:2025', 'sum', 1), ('kev', 'x', 1), ('pkg:debian:12', '1', 1), ('msrc:2026-Dec', 'x', 1)",
		"INSERT INTO pkg_rule VALUES('debian:12', 'CVE-2026-0001', 'expat', '2', 0)", "INSERT INTO kev VALUES('CVE-2026-0001', '', '', '', '', '')"} {
		if _, err := b.Sources.ExecContext(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"nvd", "kev"} {
		if err := ChangedSite(t.Context(), b, id); err != nil {
			t.Fatal(err)
		}
	}
	n, _ := count(t.Context(), b, "SELECT count(*) FROM cve")
	m, _ := count(t.Context(), b, "SELECT count(*) FROM meta")
	k, _ := count(t.Context(), b, "SELECT count(*) FROM kev")
	p, _ := count(t.Context(), b, "SELECT count(*) FROM pkg_rule")
	v, _ := count(t.Context(), b, "SELECT count(*) FROM meta WHERE time=0 AND (key='pkg:debian:12' OR key='msrc:2026-Dec' AND value='')")
	if p != 1 || v != 2 {
		t.Error("the patches stay as a reference and are read again:", p, v)
	}
	if n != 0 || m != 3 || k != 1 {
		t.Error("NVD starts from scratch and KEV keeps something to compare with:", n, m, k)
	}
}

// Deleting the data does not help sneak in a file that was already halted.
func TestHaltedStaysHalted(t *testing.T) {
	b := openBase(t)
	previous := fetch
	defer func() { fetch = previous }()
	kev := kevOf(2000, 0)
	fetch = func(_ context.Context, d string) ([]byte, error) {
		if strings.Contains(d, "known_exploited") || strings.Contains(d, "mirror.test") {
			return kev, nil
		}
		return nil, errMissing
	}
	run := func(p Request) (n int) {
		t.Helper()
		p.Notify, p.Progress = func(msg.M) {}, func(int, int) {}
		if _, err := Update(t.Context(), b, p); err != nil {
			t.Fatal(err)
		}
		n, _ = count(t.Context(), b, "SELECT count(*) FROM kev")
		return n
	}
	run(Request{})
	kev = kevOf(1100, 0)
	run(Request{Force: true})
	if err := Remove(t.Context(), b, "kev"); err != nil {
		t.Fatal(err)
	}
	if n := run(Request{Force: true}); n != 0 {
		t.Fatal("a halted file got in:", n)
	}
	kev = kevOf(1101, 0) // not even by changing it a little
	if n := run(Request{Force: true}); n != 0 {
		t.Fatal("a file similar to the halted one got in:", n)
	}
	// Another address is tried right away, without waiting for its turn.
	if err := SaveSetting(t.Context(), b, "kev", Setting{Address: "https://mirror.test/kev.json"}); err != nil {
		t.Fatal(err)
	}
	kev = kevOf(2000, 0)
	if n := run(Request{}); n != 2000 {
		t.Fatal(n)
	}
}

// Debian downloads one file for all its versions: each has to be able to halt and be accepted.
func TestDebianHaltsAndIsAccepted(t *testing.T) {
	b := openBase(t)
	previous := fetch
	defer func() { fetch = previous }()
	list := func(n int) []byte {
		d := map[string]any{}
		for i := range 1500 {
			state := "resolved"
			if i >= n {
				state = "open"
			}
			r := map[string]string{"status": state, "fixed_version": "2"}
			d[fmt.Sprintf("package%d", i)] = map[string]any{fmt.Sprintf("CVE-2026-%05d", i): map[string]any{"releases": map[string]any{"bookworm": r, "trixie": r}}}
		}
		x, _ := json.Marshal(d)
		return x
	}
	raw := list(1500)
	fetch = func(_ context.Context, d string) ([]byte, error) {
		if strings.Contains(d, "security-tracker") {
			return raw, nil
		}
		return nil, errMissing
	}
	run := func(p Request) (n int, x Problem) {
		t.Helper()
		p.Notify, p.Progress, p.Distros = func(msg.M) {}, func(int, int) {}, [][2]string{{"debian", "12"}, {"debian", "13"}}
		if _, err := Update(t.Context(), b, p); err != nil {
			t.Fatal(err)
		}
		n, _ = count(t.Context(), b, "SELECT count(*) FROM pkg_rule")
		m, err := Problems(t.Context(), b)
		if err != nil {
			t.Fatal(err)
		}
		return n, m["debian"]
	}
	if n, x := run(Request{}); n != 3000 || x.Result != "" {
		t.Fatal(n, x)
	}
	raw = list(500)
	n, x := run(Request{Force: true})
	if n != 3000 || len(x.Halted) != 1 || x.Halted[0].Fingerprint == "" || !strings.Contains(x.Halted[0].Detail.String(), "debian 12") || !strings.Contains(x.Halted[0].Detail.String(), "debian 13") {
		t.Fatal(n, x)
	}
	if n, x := run(Request{Accept: []string{x.Halted[0].Fingerprint}}); n != 1000 || x.Result != "" {
		t.Fatal(n, x)
	}
}

func TestAllReasonsShown(t *testing.T) {
	c := &control{}
	c.start("epss", "epss")
	ctx := context.WithValue(t.Context(), controlKey{}, c)
	c.files["x"] = file{address: "x", fingerprint: "abc"}
	ctx = reviewing(ctx, "x")
	_ = halt(ctx, 90, 100, 1, 0.1, msg.T("reason one {n} of {total}", "n", 90, "total", 100))
	_ = halt(ctx, 80, 100, 1, 0.1, msg.T("reason two {n} of {total}", "n", 80, "total", 100))
	if len(c.halted) != 1 || c.halted[0].detail().String() != "reason one 90 of 100; reason two 80 of 100" {
		t.Error(c.halted)
	}
}

// Retrying a file halted for two reasons must not make what is stored grow.
func TestRetryDoesNotPileUp(t *testing.T) {
	b := openBase(t)
	previous := fetch
	defer func() { fetch = previous }()
	kev := kevOf(3000, 0)
	fetch = func(_ context.Context, d string) ([]byte, error) {
		if strings.Contains(d, "known_exploited") {
			return kev, nil
		}
		return nil, errMissing
	}
	detail := ""
	for i := range 6 {
		if _, err := Update(t.Context(), b, Request{Force: true, Notify: func(msg.M) {}, Progress: func(int, int) {}}); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			kev = kevOf(2000, 50_000) // all of them disappear and others appear
			continue
		}
		m, err := Problems(t.Context(), b)
		if err != nil || len(m["kev"].Halted) != 1 {
			t.Fatal(m, err)
		}
		d := m["kev"].Halted[0].Detail.String()
		if detail == "" {
			detail = d
		}
		if d != detail || strings.Count(d, "; ") != 1 {
			t.Fatalf("round %d: %s", i, d)
		}
	}
}

func TestForeignSourceCap(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		chunk := make([]byte, 1<<20)
		for { // it never ends
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer s.Close()
	previous := client
	client = s.Client()
	defer func() { client = previous }()
	p := Custom{Name: "Foreign", Format: "csv", Address: s.URL + "/x.csv"}
	if _, err := PrepareCustom(t.Context(), &p, nil); err == nil || !strings.Contains(err.Error(), "too big") {
		t.Error(err)
	}
}

// If it is cut halfway, the piece that arrived is not used, even if it is a readable CSV.
func TestTruncatedDownload(t *testing.T) {
	for name, header := range map[string]string{"with length": "Content-Length: 5000\r\n", "in chunks": "Transfer-Encoding: chunked\r\n", "unannounced": ""} {
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			c, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			body := "cve,exploited\nCVE-2026-0001,yes\n"
			if name == "in chunks" {
				body = fmt.Sprintf("%x\r\n%s\r\n", len(body), body)
			}
			fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nConnection: close\r\n%s\r\n%s", header, body)
			c.(interface{ NetConn() net.Conn }).NetConn().Close() // without saying goodbye, like a loose cable
		}))
		previous := client
		client = s.Client()
		p := Custom{Name: "Foreign", Format: "csv", Address: s.URL + "/x.csv"}
		xs, err := PrepareCustom(t.Context(), &p, nil)
		if err == nil || !strings.Contains(err.Error(), "was cut") && !strings.Contains(err.Error(), "arrived complete") {
			t.Errorf("%s: %v %v", name, xs, err)
		}
		client = previous
		s.Close()
	}
}

func TestCompare(t *testing.T) {
	b := openBase(t)
	p := Custom{Name: "One", Format: "csv"}
	if err := b.Tx(t.Context(), func(tx *sql.Tx) error {
		return SaveCustom(t.Context(), tx, &p, []Notice{{CVE: "A"}, {CVE: "B", Exploited: true}, {CVE: "C", Note: "x"}})
	}); err != nil {
		t.Fatal(err)
	}
	d, err := Compare(t.Context(), b, p.ID, []Notice{{CVE: "A", Exploited: true}, {CVE: "C", Note: "other"}, {CVE: "D"}, {CVE: "E", Exploited: true}})
	if err != nil || d != (Difference{Before: 3, Missing: 1, Added: 2, Exploited: 2, RangesBefore: 3, RangesMissing: 1}) {
		t.Fatal(d, err)
	}
}

// Padding with many ranges of the same vulnerability does not make the total bigger.
func TestComparePadding(t *testing.T) {
	b := openBase(t)
	p := Custom{Name: "One", Format: "csv"}
	var real, padding []Notice
	for i := range 40 {
		real = append(real, Notice{CVE: fmt.Sprint("R", i), Product: "x"})
	}
	for i := range 1000 {
		padding = append(padding, Notice{CVE: "Z", Product: "x", Rules: []version.Rule{{Version: fmt.Sprint(i)}}})
	}
	if err := b.Tx(t.Context(), func(tx *sql.Tx) error {
		return SaveCustom(t.Context(), tx, &p, append(real, padding...))
	}); err != nil {
		t.Fatal(err)
	}
	d, err := Compare(t.Context(), b, p.ID, padding)
	if err != nil || d != (Difference{Before: 41, Missing: 40, RangesBefore: 1040, RangesMissing: 40}) {
		t.Fatal(d, err)
	}
	if d, err = Compare(t.Context(), b, p.ID, append(real, padding[1:]...)); err != nil || d.Missing != 1 {
		t.Fatal(d, err)
	}
	// A single vulnerability that loses almost all its ranges shows in the other count.
	if d, err = Compare(t.Context(), b, p.ID, append(real, padding[:100]...)); err != nil || d.Missing != 1 || d.RangesMissing != 900 {
		t.Fatal(d, err)
	}
}

// An odd date from CISA must not make a vulnerability stop being listed as exploited.
func TestKEVWithOddDates(t *testing.T) {
	b := openBase(t)
	raw := strings.Replace(string(kevOf(1200, 1)), "2026-01-01", "", 1)
	raw = strings.Replace(raw, "2026-01-01", "9999-12-31", 1)
	raw = strings.Replace(raw, "2026-01-01", "<img src=x>", 1)
	if _, err := LoadKEV(t.Context(), b, []byte(raw)); err != nil {
		t.Fatal(err)
	}
	var total, odd, empties int
	if err := b.QueryRowContext(t.Context(), "SELECT count(*), sum(added=?), sum(added='') FROM kev", NoDate).Scan(&total, &odd, &empties); err != nil || total != 1200 || odd != 3 || empties != 0 {
		t.Fatal(total, odd, empties, err)
	}
	for _, bad := range []string{strings.ReplaceAll(raw, "2026-01-01", "january"), strings.Replace(raw, "CVE-2020-00005", "something", 1)} {
		if _, err := LoadKEV(t.Context(), b, []byte(bad)); err == nil || !strings.Contains(err.Error(), "changed its format") {
			t.Error(err)
		}
	}
}

func TestImpossibleEPSS(t *testing.T) {
	b := openBase(t)
	do := func(latest string) error {
		var x bytes.Buffer
		z := gzip.NewWriter(&x)
		fmt.Fprint(z, "#model_version:v1,score_date:2026-12-30T00:00:00Z\ncve,epss,percentile\n")
		for i := range 100_000 {
			fmt.Fprintf(z, "CVE-2020-%06d,0.01,0.5\n", i)
		}
		fmt.Fprintln(z, latest)
		z.Close()
		_, err := LoadEPSS(t.Context(), b, x.Bytes())
		return err
	}
	if err := do("CVE-2021-0001,1,0"); err != nil {
		t.Fatal(err)
	}
	for _, x := range []string{"CVE-2021-0001,-0.1,0.5", "CVE-2021-0001,1.1,0.5", "CVE-2021-0001,NaN,0.5", "CVE-2021-0001,0.5,Inf", "CVE-2021-0001,2i,0.5", "something,0.5,0.5"} {
		if do(x) == nil {
			t.Error("accepted", x)
		}
	}
	var n int
	if err := b.QueryRowContext(t.Context(), "SELECT count(*) FROM epss").Scan(&n); err != nil || n != 100_001 {
		t.Error("it touched the previous data", n, err)
	}
}

func TestScoreAndDay(t *testing.T) {
	for n, valid := range map[float64]bool{0: true, 10: true, -0.1: false, 10.1: false, math.Inf(1): false} {
		if score(n) != valid {
			t.Error(n)
		}
	}
	if score(math.NaN()) || day("2026-02-30T00:00") != "" || day("x") != "" || day("2026-02-28T00:00:00.000") != "2026-02-28" {
		t.Error("accepted something impossible")
	}
}

// The errors that are stored can still be translated, and keep their cause.
func TestErrorsStayMessages(t *testing.T) {
	c := &control{}
	c.start("kev", "kev")
	ctx := context.WithValue(t.Context(), controlKey{}, c)
	err := together(nil, halt(ctx, 90, 100, 1, 0.1, msg.T("one {n}", "n", 90)), about("2024", ErrOffline))
	m := describe(err)
	if want := "sudden change, the previous list is kept: one 90; 2024: no connection"; m.String() != want || msg.Load(m.Store()).String() != want || err.Error() != want {
		t.Error(m)
	}
	if !errors.Is(err, ErrOffline) || together(nil, nil) != nil || m.ID == "" {
		t.Error("lost the cause", err)
	}
}
