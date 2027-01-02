// Package web is the interface: it only listens on this computer and asks for a user and password.
package web

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"path"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/report"
	"github.com/vcarulla/sugaar/internal/vault"
)

//go:embed static
var static embed.FS

const maxBody = 4 << 20

type Server struct {
	b        *vault.Vault
	access   *access
	listener net.Listener
	hosts    []string

	mu         sync.Mutex
	task       Task
	tries      int // downloads in a row with errors
	background context.Context
	wg         sync.WaitGroup

	pictures struct {
		sync.Mutex
		last *picture
	}

	network   network
	strangers strangers
	addons    []*addon
	manual    bool // no automatic downloads
	again     bool // something new appeared during a download
	download  func(context.Context, *vault.Vault, bool, []string, func(msg.M), func(int, int)) ([]msg.M, error)
	releases  func(context.Context) ([]feeds.Release, error)
	version   string
	build     string
	quit      func()
	upgrade   upgrade
	port      int
	secret    []byte // proves to this same user that it is Sugaar who answers
	startup   startup
	reader    func(context.Context, string) (*report.Report, error)
}

// New takes the port. With 0 it picks a free one.
func New(ctx context.Context, b *vault.Vault, port int) (*Server, error) {
	if port < 0 || port > 65535 {
		return nil, msg.E("Port {port} does not exist: they go from 1 to 65535.", "port", strconv.Itoa(port))
	}
	o, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, msg.E("Port {port} cannot be used, maybe Sugaar is already open: {err}", "port", strconv.Itoa(port), "err", err)
	}
	port = o.Addr().(*net.TCPAddr).Port
	a, err := newAccess(ctx, b, port)
	if err != nil {
		o.Close()
		return nil, err
	}
	s := &Server{b: b, access: a, listener: o, port: port, background: ctx, startup: installedStartup, addons: newAddons(), reader: report.Read, download: UpdateAll, releases: feeds.Releases, task: newTask(), network: network{turns: make(chan struct{}, 4)},
		hosts: []string{fmt.Sprintf("127.0.0.1:%d", port), fmt.Sprintf("localhost:%d", port)}}
	s.applyIdle(ctx)
	return s, nil
}

// OnQuit says what to do when someone closes Sugaar from the page.
func (s *Server) OnQuit(f func()) { s.quit = f }

// NoUpdate leaves downloads on demand only.
func (s *Server) NoUpdate() { s.manual = true }

// Address to open in the browser. The first time it carries the setup code after the hash, which
// browsers do not send over the network.
func (s *Server) Address() string {
	d := "http://" + s.hosts[0] + "/"
	if c := s.access.pending(); c != "" {
		d += "#signup=" + c
	}
	return d
}

// Serve runs until the context is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	h := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	// Browsers open connections in advance. Shutdown waits five seconds for the ones that never asked for anything.
	var unused sync.Map
	h.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateNew {
			unused.Store(c, nil)
		} else {
			unused.Delete(c)
		}
	}
	end := make(chan error, 1)
	go func() { end <- h.Serve(s.listener) }()
	select {
	case err := <-end:
		return err
	case <-ctx.Done():
	}
	closing, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	s.closeNetwork()
	s.listener.Close() // no new ones from here on
	unused.Range(func(c, _ any) bool {
		c.(net.Conn).Close()
		return true
	})
	err := h.Shutdown(closing)
	s.wg.Wait()
	return err
}

// pageFiles are the ones of the page, by name.
var pageFiles = sync.OnceValue(func() map[string][]byte {
	files := map[string][]byte{}
	entries, err := static.ReadDir("static")
	for _, e := range entries {
		if err == nil {
			files[e.Name()], err = static.ReadFile("static/" + e.Name())
		}
	}
	if err != nil {
		panic(err)
	}
	return files
})

var kinds = map[string]string{".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
	".svg": "image/svg+xml", ".ico": "image/x-icon", ".webp": "image/webp"}

// pageID changes whenever the page does. A tab left open while the program is replaced compares it and reloads:
// otherwise the old page would misread what the new program answers.
var pageID = sync.OnceValue(func() string {
	h, files := sha256.New(), pageFiles()
	for _, name := range slices.Sorted(maps.Keys(files)) {
		h.Write(files[name])
	}
	for _, a := range newAddons() {
		h.Write(a.Page())
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
})

func (s *Server) handler() http.Handler {
	m := http.NewServeMux()
	for name, body := range pageFiles() {
		if name == "index.html" {
			name, body = "{$}", bytes.Replace(body, []byte("{page}"), []byte(pageID()), 1)
		}
		kind := cmp.Or(kinds[path.Ext(name)], kinds[".html"])
		m.HandleFunc("GET /"+name, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", kind)
			w.Write(body)
		})
	}
	for _, a := range s.addons {
		m.HandleFunc("GET /addons/"+a.id+".js", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", kinds[".js"])
			w.Write(a.Page())
		})
	}
	s.public(m)
	s.languages(m)
	s.private(m)

	external := http.NewCrossOriginProtection()
	external.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { notAllowed(w) }))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := w.Header()
		c.Set("Cache-Control", "no-store")
		c.Set("X-Sugaar-Page", pageID())
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("Referrer-Policy", "no-referrer")
		c.Set("Cross-Origin-Resource-Policy", "same-origin")
		c.Set("Cross-Origin-Opener-Policy", "same-origin")
		c.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "+
			"connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		// An external site can point its name to 127.0.0.1: our own name is required.
		if !slices.Contains(s.hosts, r.Host) {
			notAllowed(w)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		external.Handler(m).ServeHTTP(w, r)
	})
}

func notAllowed(w http.ResponseWriter) {
	respond(w, http.StatusForbidden, map[string]any{"error": msg.T("Request not allowed.")})
}

func respond(w http.ResponseWriter, code int, x any) {
	b, err := json.Marshal(x)
	if err != nil {
		slog.Error("response", "error", err)
		code = http.StatusInternalServerError
		b, _ = json.Marshal(map[string]any{"error": msg.T("Internal error.")})
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	w.Write(b)
}

// refusal is an error for people with its own HTTP status.
type refusal struct {
	code int
	text msg.M
}

func (e *refusal) Error() string { return e.text.String() }

func denied(m msg.M) error { return &refusal{http.StatusForbidden, m} }
func wait(m msg.M) error   { return &refusal{http.StatusTooManyRequests, m} }

// errInvalid is for what the page would never send.
var errInvalid = msg.E("The request is not valid.")

func fail(w http.ResponseWriter, err error) {
	var no *refusal
	var big *http.MaxBytesError
	var confirm *errConfirm
	text, own := msg.For(err)
	code := http.StatusBadRequest
	switch {
	case errors.As(err, &confirm):
		respond(w, http.StatusConflict, map[string]any{"error": msg.T("This source changes a lot of what you see."), "confirm": confirm})
		return
	case errors.As(err, &no):
		code, text = no.code, no.text
	case errors.Is(err, model.ErrChange):
		code = http.StatusConflict
	case errors.Is(err, errBusy):
		code, text = http.StatusServiceUnavailable, msg.T("Sugaar is busy. Try again in a while.")
	case errors.As(err, &big):
		code, text = http.StatusRequestEntityTooLarge, msg.T("The request is too large.")
	case !own:
		slog.Error("request", "error", err)
		code, text = http.StatusInternalServerError, msg.T("Internal error. The details are in the program's output.")
	}
	respond(w, code, map[string]any{"error": text})
}

// ReadBody takes the JSON of a request, and nothing else.
func ReadBody[T any](r *http.Request) (x T, err error) {
	d := json.NewDecoder(r.Body)
	if err = d.Decode(&x); err != nil {
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			return x, err
		}
		return x, errInvalid
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return x, errInvalid
	}
	return x, nil
}

// public are the routes that need no session.
func (s *Server) public(m *http.ServeMux) {
	m.HandleFunc("GET /api/alive", s.alive)
	m.HandleFunc("GET /api/session", func(w http.ResponseWriter, r *http.Request) {
		user := ""
		if x := s.access.who(r, false); x != nil {
			user = x.user
		}
		respond(w, http.StatusOK, map[string]any{"user": user, "signup": s.access.pending() != "", "version": s.version, "build": s.build})
	})
	type input struct{ Code, User, Password string }
	logIn := func(f func(context.Context, input) error) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			p, err := ReadBody[input](r)
			if err == nil {
				err = f(r.Context(), p)
			}
			if err == nil {
				err = vault.LogAction(r.Context(), s.b, p.User, msg.T("signed in"), msg.M{})
			}
			if err != nil {
				fail(w, err)
				return
			}
			respond(w, http.StatusOK, map[string]string{"token": s.access.open(w, p.User)})
		}
	}
	m.HandleFunc("POST /api/signup", logIn(func(ctx context.Context, p input) error {
		return s.access.createFirst(ctx, p.Code, p.User, p.Password)
	}))
	m.HandleFunc("POST /api/login", logIn(func(ctx context.Context, p input) error {
		return s.access.check(ctx, p.User, p.Password)
	}))
	m.HandleFunc("POST /api/logout", func(w http.ResponseWriter, r *http.Request) {
		s.access.close(w, r)
		respond(w, http.StatusOK, struct{}{})
	})
}
