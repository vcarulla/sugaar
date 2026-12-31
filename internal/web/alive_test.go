package web

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAlive(t *testing.T) {
	c := startTest(t)
	good := strings.Repeat("ab", 32)
	c.expect(400, "GET", "/api/alive?nonce="+good, "") // nothing to prove it with
	dir := t.TempDir()
	if Alive(t.Context(), dir, c.s.port) {
		t.Error("recognized without a file")
	}
	remove, err := c.s.Recognizable(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !Alive(t.Context(), dir, c.s.port) {
		t.Fatal("it does not recognize its own")
	}
	file := aliveFile(dir, c.s.port)
	if i, err := os.Stat(file); err != nil || runtime.GOOS != "windows" && i.Mode().Perm() != 0o600 {
		t.Error(i, err)
	}
	for _, bad := range []string{"", "?nonce=", "?nonce=ab", "?nonce=" + good + "ab", "?nonce=" + strings.Repeat("zz", 32)} {
		c.expect(400, "GET", "/api/alive"+bad, "")
	}

	// Someone else in another port, with the file in place: one that invents, and one that asks the real one.
	secret, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for name, answer := range map[string]http.HandlerFunc{
		"invents": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Sugaar-Page", pageID())
			_, _ = io.WriteString(w, `{"proof":"`+good+`"}`)
		},
		"empty": func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"proof":""}`) },
		"redirects": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://"+c.s.hosts[0]+r.URL.String(), http.StatusFound)
		},
		"passes on": func(w http.ResponseWriter, r *http.Request) {
			x, err := http.Get("http://" + c.s.hosts[0] + r.URL.String())
			if err != nil {
				return
			}
			defer x.Body.Close()
			_, _ = io.Copy(w, x.Body)
		},
	} {
		f := httptest.NewServer(answer)
		port := f.Listener.Addr().(*net.TCPAddr).Port
		if err := os.WriteFile(aliveFile(dir, port), secret, 0o600); err != nil {
			t.Fatal(err)
		}
		if Alive(t.Context(), dir, port) {
			t.Error("fooled by one that", name, strconv.Itoa(port))
		}
		f.Close()
	}
	remove()
	if exists, _ := os.Stat(file); exists != nil || Alive(t.Context(), dir, c.s.port) {
		t.Error("the file stayed")
	}
}

// Browsers leave connections open without asking for anything: they cannot delay closing.
func TestClosesAtOnce(t *testing.T) {
	var from time.Time
	t.Run("open", func(t *testing.T) {
		c := startTest(t)
		for range 5 {
			x, err := net.Dial("tcp", c.s.hosts[0])
			if err != nil {
				t.Fatal(err)
			}
			defer func() { runtime.KeepAlive(x) }() // left open
		}
		c.expect(200, "GET", "/", "") // the ones before it were accepted
		from = time.Now()
	}) // the server closes here
	if d := time.Since(from); d > 3*time.Second {
		t.Error("it took", d)
	}
}
