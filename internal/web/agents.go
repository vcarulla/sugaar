package web

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vcarulla/sugaar/internal/channel"
	"github.com/vcarulla/sugaar/internal/intake"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/report"
	"github.com/vcarulla/sugaar/internal/texts"
	"github.com/vcarulla/sugaar/internal/vault"
)

// Enough to paste it. While the window with the code is open, the page asks for another when it expires.
const codeLife = 10 * time.Minute

var hostShape = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._()-]{0,99}$`)
var hostnameShape = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,250}[A-Za-z0-9])?$`)

// network is the port where agents report. It is closed until someone opens it.
type network struct {
	mu      sync.Mutex
	port    int // 0 = closed
	problem msg.M
	stop    func()
	turns   chan struct{}
	// Hosts reporting right now: one report at a time each. By name, because the fingerprint is renewed.
	inProgress sync.Map
	opened     time.Time // since when reports are received without interruption
	ids        atomic.Pointer[identities]
	allowance  map[string]allowance // by host
}

// allowance of reports: ten in a row, for whoever is installing or testing, and then one a minute.
type allowance struct {
	left float64
	at   time.Time
}

const reportsInARow = 10

// spend takes one report from the allowance of a host.
func (n *network) spend(host string, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	a, has := n.allowance[host]
	if !has {
		a.left = reportsInARow
	} else {
		a.left = min(reportsInARow, a.left+max(0, now.Sub(a.at).Minutes()))
	}
	if now.After(a.at) {
		a.at = now
	}
	ok := a.left >= 1
	if ok {
		a.left--
	}
	if n.allowance == nil {
		n.allowance = map[string]allowance{}
	}
	n.allowance[host] = a
	return ok
}

// ResumeNetwork opens the port again if it had been left open.
func (s *Server) ResumeNetwork(ctx context.Context) {
	v, err := setting(ctx, s.b, "port")
	if p, _ := strconv.Atoi(v); err == nil && p > 0 {
		err = s.openNetwork(ctx, p)
	}
	if err != nil {
		slog.Error("agents", "error", err)
	}
}

func (s *Server) openNetwork(ctx context.Context, port int) error {
	s.network.mu.Lock()
	defer s.network.mu.Unlock()
	if s.network.port == port {
		return nil
	}
	s.closeNetworkNow()
	err := s.b.Tx(ctx, func(tx *sql.Tx) error { _, err := s.identity(ctx, tx); return err })
	if err == nil {
		err = s.loadIdentities(ctx)
	}
	if err != nil {
		return err
	}
	conf := channel.FromServer(s.certificate)
	conf.NextProtos = []string{"http/1.1"}
	o, err := net.Listen("tcp4", ":"+strconv.Itoa(port)) // with IPv6 a single machine has addresses to spare
	if err != nil {
		s.network.problem = msg.T("Port {port} could not be opened. Maybe another program is using it.", "port", strconv.Itoa(port))
		return &refusal{http.StatusBadRequest, s.network.problem}
	}
	h := &http.Server{Handler: s.agentsHandler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute,
		WriteTimeout: 2 * time.Minute, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10,
		ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelDebug)} // network scans are of no interest
	h.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		if t, ok := c.(*tls.Conn); ok {
			return context.WithValue(ctx, connectionKey{}, t.NetConn())
		}
		return ctx
	}
	h.SetKeepAlivesEnabled(false) // one request per connection
	s.wg.Go(func() {
		if err := h.Serve(tls.NewListener(&internalOnly{Listener: o}, conf)); !errors.Is(err, http.ErrServerClosed) {
			slog.Error("agents", "error", err)
		}
	})
	s.network.port, s.network.problem, s.network.opened = port, msg.M{}, time.Now()
	s.network.stop = func() {
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if h.Shutdown(c) != nil {
			h.Close()
		}
	}
	return nil
}

func (s *Server) closeNetworkNow() {
	if s.network.stop != nil {
		s.network.stop()
	}
	s.network.stop, s.network.port, s.network.problem = nil, 0, msg.M{}
}

func (s *Server) closeNetwork() {
	s.network.mu.Lock()
	defer s.network.mu.Unlock()
	s.closeNetworkNow()
}

const (
	maxConns      = 256
	maxPerAddress = 16
)

var errBusy = errors.New("busy")

// internalOnly cuts off what comes from the internet, in case the port was published, and limits how
// many connections are open, in total and per address. If it fills up, the oldest one that is not
// from a connected host leaves: that way a stranger cannot lock the others out.
type internalOnly struct {
	net.Listener
	mu     sync.Mutex
	opened []*conn // in order of arrival
}

func (l *internalOnly) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if a, ok := c.RemoteAddr().(*net.TCPAddr); ok && channel.Internal(a.IP) {
			if x := l.take(c, a.IP.String()); x != nil {
				return x, nil
			}
		}
		c.Close()
	}
}

func (l *internalOnly) take(c net.Conn, ip string) *conn {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, x := range l.opened {
		if x.ip == ip {
			n++
		}
	}
	if n >= maxPerAddress {
		return nil
	}
	if len(l.opened) >= maxConns {
		i := slices.IndexFunc(l.opened, func(x *conn) bool { return !x.known })
		if i < 0 {
			return nil
		}
		l.opened[i].Conn.Close() // whoever is serving it gets the error and finishes
		l.opened = slices.Delete(l.opened, i, i+1)
	}
	x := &conn{Conn: c, list: l, ip: ip}
	l.opened = append(l.opened, x)
	return x
}

type conn struct {
	net.Conn
	list  *internalOnly
	ip    string
	known bool // from a connected host
}

func (c *conn) Close() error {
	c.list.mu.Lock()
	c.list.opened = slices.DeleteFunc(c.list.opened, func(x *conn) bool { return x == c })
	c.list.mu.Unlock()
	return c.Conn.Close()
}

type connectionKey struct{}

// recognize marks the connection of a request as coming from a connected host.
func recognize(ctx context.Context) {
	if c, ok := ctx.Value(connectionKey{}).(*conn); ok {
		c.list.mu.Lock()
		c.known = true
		c.list.mu.Unlock()
	}
}

func (s *Server) agentsHandler() http.Handler {
	m := http.NewServeMux()
	handle := func(path string, f func(context.Context, *http.Request, string) error) {
		m.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			if path == channel.JoinPath {
				// Anyone can ask for this: there is little time to send the code.
				_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(10 * time.Second))
			}
			fingerprint := channel.Fingerprint(r.TLS.PeerCertificates[0].Raw)
			if err := f(r.Context(), r, fingerprint); err != nil {
				fail(w, err)
				return
			}
			s.strangers.forget(r.RemoteAddr)
			w.Header().Set(channel.Header, s.network.ids.Load().current)
			if path == channel.ReportPath || path == channel.CheckPath {
				if err := s.tellPace(r.Context(), w.Header(), fingerprint); err != nil {
					fail(w, err)
					return
				}
			}
			w.WriteHeader(http.StatusNoContent) // when to report is all an agent can be told
		})
	}
	handle(channel.JoinPath, s.join)
	handle(channel.ReportPath, s.receive)
	handle(channel.RenewPath, s.announce)
	handle(channel.CheckPath, s.check)
	return m
}

func (s *Server) join(ctx context.Context, r *http.Request, fingerprint string) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 4<<10)
	p, err := ReadBody[struct{ Token string }](r)
	if err != nil {
		return err
	}
	// First a look without writing: whoever has no code does not keep the database busy.
	var has int
	if err := s.b.QueryRowContext(ctx, "SELECT count(*) FROM invitation WHERE token=?", channel.Fingerprint([]byte(p.Token))).Scan(&has); err != nil {
		return err
	}
	if has == 0 {
		return denied(msg.T("The code was already used or has expired. Create another one in Sugaar."))
	}
	return s.b.Tx(ctx, func(tx *sql.Tx) error {
		var host, environment string
		err := tx.QueryRowContext(ctx, "DELETE FROM invitation WHERE token=? AND expires>? RETURNING host, environment",
			channel.Fingerprint([]byte(p.Token)), time.Now().Unix()).Scan(&host, &environment)
		if errors.Is(err, sql.ErrNoRows) {
			return denied(msg.T("The code was already used or has expired. Create another one in Sugaar."))
		} else if err != nil {
			return err
		}
		// Joining again replaces the previous agent of the same host.
		if err := retire(ctx, tx, host); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE pace SET asked=0, listens=0 WHERE host=?", host); err != nil {
			return err
		}
		since := now()
		if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO agent VALUES(?,?,?,'','','','','','',?,'','')", host, fingerprint, since, since); err != nil {
			return err
		}
		if environment != "" {
			if err := model.SetEnvironment(ctx, tx, host, environment); err != nil {
				return err
			}
		}
		return vault.LogAction(ctx, tx, agentOf(host), msg.T("host: connected"), msg.M{})
	})
}

func now() string { return time.Now().Format(time.RFC3339) }

// agentOf is who appears in the log when a host does something on its own.
func agentOf(host string) string { return "agent: " + host }

func (s *Server) receive(ctx context.Context, r *http.Request, fingerprint string) error {
	began := time.Now()
	host, err := s.hostOf(ctx, fingerprint)
	if err != nil {
		return err
	}
	recognize(ctx)
	// Only here, once the host is recognized, is a slot taken: each report uses memory.
	if _, busy := s.network.inProgress.LoadOrStore(host, true); busy {
		return wait(msg.T("This host is already sending a report."))
	}
	defer s.network.inProgress.Delete(host)
	if !s.network.spend(host, time.Now()) {
		return wait(msg.T("This host is sending too many reports."))
	}
	select {
	case s.network.turns <- struct{}{}:
		defer func() { <-s.network.turns }()
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(20 * time.Second):
		return errBusy
	}
	r.Body = http.MaxBytesReader(nil, r.Body, report.MaxBytes)
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	if bytes.Count(b, []byte(",")) > report.MaxItems {
		return msg.E("The report is not valid: too many items")
	}
	var i report.Report
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&i); err != nil {
		return msg.E("The report cannot be understood. Update the agent and the server to the same version.")
	}
	if err := i.Validate(); err != nil {
		return err
	}
	if err := s.apply(ctx, host, fingerprint, &i, nil); err != nil {
		return err
	}
	_, listens := r.Header[channel.PaceHeader]
	return errors.Join(s.recordPace(ctx, host, listens, began), s.recordServer(ctx, fingerprint, r.TLS.ServerName), s.recordAddress(ctx, host, fingerprint, r.RemoteAddr))
}

// apply saves an already validated report, without what was chosen not to watch.
func (s *Server) apply(ctx context.Context, host, fingerprint string, i *report.Report, skip []string) error {
	err := s.b.Tx(ctx, func(tx *sql.Tx) error {
		before, err := model.Read(ctx, tx)
		if err != nil {
			return err
		}
		present, err := intake.Currents(ctx, tx, host)
		if err == nil {
			err = intake.Resolve(ctx, tx, i, present)
		}
		if err != nil {
			return err
		}
		i.Products = slices.DeleteFunc(i.Products, func(p report.Product) bool { return slices.Contains(skip, p.Origin) })
		if fingerprint != intake.LocalFingerprint {
			odd, err := intake.Odd(ctx, tx, host, i)
			if err != nil {
				return err
			}
			for _, x := range odd {
				if err := suspect(ctx, tx, host, x.Kind, x.Detail); err != nil {
					return err
				}
			}
		}
		changes, err := intake.Apply(ctx, tx, host, i, model.Today())
		if err != nil {
			return err
		}
		if err := recordFixed(ctx, tx, before, host, false); err != nil {
			return err
		}
		notices, err := json.Marshal(append([]msg.M{}, i.Notices...)) // never null: the page counts them
		if err != nil {
			return err
		}
		x, err := tx.ExecContext(ctx, "UPDATE agent SET seen=?, program=?, platform=?, notices=?, uncatalogued=? WHERE host=? AND fingerprint=?",
			now(), i.Agent, i.Platform, string(notices), strings.Join(i.Uncatalogued, "\n"), host, fingerprint)
		if err != nil {
			return err
		}
		if n, err := x.RowsAffected(); err != nil || n != 1 { // it was removed while reporting
			return errors.Join(err, notConnected)
		}
		if len(changes) == 0 {
			return nil
		}
		some := changes[:min(len(changes), 20)]
		if n := len(changes) - 20; n > 0 {
			some = append(slices.Clone(some), msg.T("and {n} more", "n", n))
		}
		return vault.LogAction(ctx, tx, agentOf(host), msg.T("inventory: reported changes"), msg.Join("; ", some...))
	})
	if err == nil {
		s.hostChanged(ctx)
	}
	return err
}

// addresses of this computer on private networks, the usual way out first.
func addresses() []string {
	main := ""
	// UDP sends nothing when connecting: it only asks the system which way it would go out.
	if c, err := net.Dial("udp4", "192.0.2.1:9"); err == nil {
		main = c.LocalAddr().(*net.UDPAddr).IP.String()
		c.Close()
	}
	out := []string{}
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		n, ok := a.(*net.IPNet)
		if ok && n.IP.To4() != nil && channel.Internal(n.IP) && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			out = append(out, n.IP.String())
		}
	}
	slices.SortStableFunc(out, func(a, b string) int { return cmp.Compare(boolInt(b == main), boolInt(a == main)) })
	return slices.Compact(out)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Server) agentsState(ctx context.Context, q vault.Querier) (map[string]any, error) {
	list, err := intake.Agents(ctx, q)
	if err != nil {
		return nil, err
	}
	type invitation struct {
		Host    string `json:"host"`
		Expires int64  `json:"expires"`
	}
	inv, err := vault.Read(ctx, q, "SELECT host, expires FROM invitation ORDER BY host", // expired ones are shown as such
		func(r *sql.Rows, i *invitation) error { return r.Scan(&i.Host, &i.Expires) })
	if err != nil {
		return nil, err
	}
	knocked, _ := s.strangers.list(time.Now())
	s.network.mu.Lock()
	defer s.network.mu.Unlock()
	return map[string]any{"strangers": knocked, "port": s.network.port, "default_port": channel.Port, "problem": s.network.problem,
		"addresses": addresses(), "list": list, "invitations": inv}, nil
}

// receiveReports opens again the port that was in use when it was closed.
func (s *Server) receiveReports(r *http.Request, user string) error {
	ctx := r.Context()
	v, err := setting(ctx, s.b, "previous_port")
	if err != nil {
		return err
	}
	port, _ := strconv.Atoi(v)
	if port == 0 {
		port = channel.Port
	}
	if err := s.openNetwork(ctx, port); err != nil {
		return err
	}
	return s.b.Tx(ctx, func(tx *sql.Tx) error {
		return errors.Join(setSetting(ctx, tx, "port", strconv.Itoa(port)),
			vault.LogAction(ctx, tx, user, msg.T("hosts: started receiving reports again"), msg.M{}))
	})
}

// pauseReports closes the port, and remembers it: it is the one the hosts know.
func (s *Server) pauseReports(r *http.Request, user string) error {
	s.closeNetwork()
	ctx := r.Context()
	return s.b.Tx(ctx, func(tx *sql.Tx) error {
		port, err := setting(ctx, tx, "port")
		if err != nil {
			return err
		}
		if port != "" && port != "0" {
			if err := setSetting(ctx, tx, "previous_port", port); err != nil {
				return err
			}
		}
		return errors.Join(setSetting(ctx, tx, "port", "0"),
			vault.LogAction(ctx, tx, user, msg.T("hosts: stopped receiving reports"), msg.M{}))
	})
}

// invite creates the single-use code. The port opens the first time someone is invited. With renew it only
// replaces one that is still waiting: if the host has just connected, no loose code is left behind.
func (s *Server) invite(r *http.Request, user string, renew bool) (any, error) {
	p, err := ReadBody[struct {
		Host, Address, Environment string
		Port                       int
	}](r)
	if err != nil {
		return nil, err
	}
	p.Host, p.Address = texts.Clean(p.Host), strings.TrimSpace(p.Address)
	if !hostShape.MatchString(p.Host) {
		return nil, msg.E("The host name can have letters, numbers, spaces, dots and hyphens.")
	}
	if !hostnameShape.MatchString(p.Address) {
		return nil, msg.E("The address of this computer is not valid: use an IP or a name, without http:// or a port.")
	}
	p.Environment = texts.Clean(p.Environment)
	if err := texts.Measure(msg.T("environment"), p.Environment, texts.Environment); err != nil {
		return nil, err
	}
	if p.Port < 1024 || p.Port > 65535 {
		return nil, msg.E("The port must be between 1024 and 65535.")
	}
	ctx := r.Context()
	s.network.mu.Lock()
	opened := s.network.port
	s.network.mu.Unlock()
	if renew && opened != p.Port {
		return nil, msg.E("There is no code waiting for this host.")
	}
	if opened != p.Port {
		if opened != 0 {
			return nil, msg.E("Reports are already received on port {port}.", "port", strconv.Itoa(opened))
		}
		if err := s.openNetwork(ctx, p.Port); err != nil {
			return nil, err
		}
	}
	token, summary := channel.NewToken()
	c := channel.Code{Token: token, Addresses: []string{net.JoinHostPort(p.Address, strconv.Itoa(p.Port))}}
	err = s.b.Tx(ctx, func(tx *sql.Tx) error {
		id, err := s.identity(ctx, tx)
		if err != nil {
			return err
		}
		if c.Server, err = channel.FingerprintOf(id); err != nil {
			return err
		}
		if err := setSetting(ctx, tx, "port", strconv.Itoa(p.Port)); err != nil {
			return err
		}
		old, err := tx.ExecContext(ctx, "DELETE FROM invitation WHERE host=?", p.Host)
		if err != nil {
			return err
		}
		if n, err := old.RowsAffected(); err != nil {
			return err
		} else if renew && n == 0 {
			return msg.E("There is no code waiting for this host.")
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO invitation(token, host, expires, environment) VALUES(?,?,?,?)", summary, p.Host, time.Now().Add(codeLife).Unix(), p.Environment); err != nil {
			return err
		}
		action := msg.T("host: created a code")
		if renew {
			action = msg.T("host: the code expired and was replaced")
		}
		return vault.LogAction(ctx, tx, user, action, msg.Text(p.Host))
	})
	return map[string]any{"code": c.String(), "seconds": int(codeLife.Seconds())}, err
}

func removeAgent(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct {
		Host string
		Data bool // also what it reported
	}](r)
	if err != nil {
		return action, detail, err
	}
	n := int64(0)
	for _, t := range []string{"agent", "invitation"} {
		x, err := tx.ExecContext(ctx, "DELETE FROM "+t+" WHERE host=?", p.Host)
		if err != nil {
			return action, detail, err
		}
		k, _ := x.RowsAffected()
		n += k
	}
	if n == 0 {
		return action, detail, model.ErrChange
	}
	for _, t := range []string{"suspicion", "old_fingerprint", "pace"} {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+t+" WHERE host=?", p.Host); err != nil {
			return action, detail, err
		}
	}
	if p.Data {
		return msg.T("host: disconnected and its inventory deleted"), msg.Text(p.Host), intake.Forget(ctx, tx, p.Host)
	}
	return msg.T("host: disconnected"), msg.Text(p.Host), nil
}
