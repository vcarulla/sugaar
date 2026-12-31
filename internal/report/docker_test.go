package report

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The agent reports for months without restarting: a report cannot leave a connection open.
func TestDockerConnectionsAreClosed(t *testing.T) {
	folder, err := os.MkdirTemp("", "s") // t.TempDir may be too long for a socket
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(folder)
	socket := filepath.Join(folder, "d")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Skip(err)
	}
	closed := make(chan bool, 10)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			io.WriteString(w, `{"Version":"29.1.3"}`)
		} else {
			io.WriteString(w, `[]`)
		}
	}))
	s.Listener.Close()
	s.Listener = l
	s.Config.ConnState = func(_ net.Conn, x http.ConnState) {
		if x == http.StateClosed {
			closed <- true
		}
	}
	s.Start()
	defer s.Close()
	i := &Report{Schema: Schema}
	i.docker(t.Context(), newDocker(socket))
	if len(i.Notices) != 0 || !i.has("docker") {
		t.Fatal(i.Notices, i.Products)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Error("the connection stayed open")
	}
}
