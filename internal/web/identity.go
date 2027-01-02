package web

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/vcarulla/sugaar/internal/channel"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

// Both ends renew their identity from time to time. Neither discards the old one until it sees the
// other using the new one, so an interruption at any point does not lock a host out.

// How long Sugaar must be open before giving up on a host that did not switch to the new one.
// By default agents report every seven hours and a bit at most; see stragglers for the others.
const stragglersWait = 8 * time.Hour

// renewalWait between two identities of the same host. Each one stays in the log.
const renewalWait = 24 * time.Hour

// Names in the settings table. They are constants because a typo here would leave an old identity valid.
const (
	identityKey         = "identity"
	previousIdentityKey = "previous_identity"
	identitySinceKey    = "identity_since"
)

// identities the server answers with: the current one and, while someone uses it, the previous one.
type identities struct {
	current, previous string // fingerprints
	currentCert       tls.Certificate
	previousCert      tls.Certificate
}

func (x *identities) choose(name string) *tls.Certificate {
	// Agents from an earlier version ask for none, or send the name of this computer: they only know
	// the oldest one.
	if x.previous != "" && name != channel.NameOf(x.current) {
		return &x.previousCert
	}
	return &x.currentCert
}

// identity of the server for the agents. It is created the first time.
func (s *Server) identity(ctx context.Context, q vault.Querier) (string, error) {
	id, err := setting(ctx, q, identityKey)
	if err != nil || id != "" {
		return id, err
	}
	if id, err = channel.NewIdentity(); err != nil {
		return "", err
	}
	return id, errors.Join(setSetting(ctx, q, identityKey, id), setSetting(ctx, q, identitySinceKey, now()))
}

func (s *Server) loadIdentities(ctx context.Context) error {
	x := &identities{}
	for key, a := range map[string]struct {
		fingerprint *string
		cert        *tls.Certificate
	}{identityKey: {&x.current, &x.currentCert}, previousIdentityKey: {&x.previous, &x.previousCert}} {
		id, err := setting(ctx, s.b, key)
		if err != nil {
			return err
		}
		if id == "" {
			continue
		}
		if *a.cert, err = channel.Read(id); err != nil {
			return err
		}
		*a.fingerprint = channel.Fingerprint(a.cert.Certificate[0])
	}
	if x.current == "" {
		return errors.New("the server identity is missing")
	}
	s.network.ids.Store(x)
	return nil
}

// RenewIdentity changes the server's when it is time, while reports are being received.
func (s *Server) RenewIdentity(ctx context.Context) {
	for {
		s.network.mu.Lock()
		opened, from := s.network.port != 0, s.network.opened
		s.network.mu.Unlock()
		if opened {
			if err := s.renewIdentity(ctx, time.Now(), time.Since(from)); err != nil && ctx.Err() == nil {
				slog.Error("identity", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

func (s *Server) renewIdentity(ctx context.Context, today time.Time, opened time.Duration) error {
	err := s.b.Tx(ctx, func(tx *sql.Tx) error {
		id, err := s.identity(ctx, tx)
		if err != nil {
			return err
		}
		current, err := channel.FingerprintOf(id)
		if err != nil {
			return err
		}
		previous, err := setting(ctx, tx, previousIdentityKey)
		if err != nil {
			return err
		}
		text, err := setting(ctx, tx, identitySinceKey)
		if err != nil {
			return err
		}
		from, err := time.Parse(time.RFC3339, text)
		if err != nil || from.After(today.Add(24*time.Hour)) { // database from before this existed, or a wrong clock
			return setSetting(ctx, tx, identitySinceKey, today.Format(time.RFC3339))
		}
		if previous != "" {
			// Still used by hosts that have not switched yet and by codes created before the change.
			var has bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM agent WHERE fingerprint<>'local' AND server<>?)
				OR EXISTS(SELECT 1 FROM invitation WHERE expires>? AND expires<=?)`, current, today.Unix(), from.Add(codeLife).Unix()).Scan(&has); err != nil {
				return err
			}
			if !has {
				previous = ""
				if _, err := tx.ExecContext(ctx, "DELETE FROM setting WHERE key=?", previousIdentityKey); err != nil {
					return err
				}
				if err := vault.LogAction(ctx, tx, "Sugaar", msg.T("hosts: discarded the previous identity"), msg.M{}); err != nil {
					return err
				}
			}
		}
		wait, err := stragglers(ctx, tx)
		if err != nil {
			return err
		}
		if today.Sub(from) < channel.IdentityLife || previous != "" && opened < wait {
			return nil
		}
		fresh, err := channel.NewIdentity()
		if err != nil {
			return err
		}
		return errors.Join(setSetting(ctx, tx, previousIdentityKey, id), setSetting(ctx, tx, identityKey, fresh),
			setSetting(ctx, tx, identitySinceKey, today.Format(time.RFC3339)),
			vault.LogAction(ctx, tx, "Sugaar", msg.T("hosts: renewed its identity"), msg.M{}))
	})
	if err != nil {
		return err
	}
	return s.loadIdentities(ctx)
}

// stragglers is how long to wait for the hosts that have not switched: more than the slowest one takes to report.
func stragglers(ctx context.Context, q vault.Querier) (time.Duration, error) {
	o, err := readOptions(ctx, q)
	if err != nil {
		return 0, err
	}
	var slowest int
	err = q.QueryRowContext(ctx, `SELECT coalesce(max(CASE WHEN coalesce(every, 0)=0 THEN ?1 ELSE every END), 0)
		FROM agent LEFT JOIN pace USING(host) WHERE fingerprint<>'local'`, o.Reports).Scan(&slowest)
	return max(stragglersWait, time.Duration(slowest)*time.Minute*6/5+30*time.Minute), err
}

var notConnected = denied(msg.T("This host is not connected to Sugaar."))

// hostOf recognizes the host by its fingerprint. If it is the one it had announced, the previous one is no longer valid.
func (s *Server) hostOf(ctx context.Context, fingerprint string) (host string, err error) {
	var announced bool
	err = s.b.QueryRowContext(ctx, "SELECT host, fingerprint<>? FROM agent WHERE fingerprint=? OR next=?", fingerprint, fingerprint, fingerprint).Scan(&host, &announced)
	if errors.Is(err, sql.ErrNoRows) {
		if err := s.checkOld(ctx, fingerprint); err != nil {
			return "", err
		}
		return "", notConnected
	}
	if err != nil || !announced {
		return host, err
	}
	return host, s.b.Tx(ctx, func(tx *sql.Tx) error {
		if err := retire(ctx, tx, host); err != nil {
			return err
		}
		x, err := tx.ExecContext(ctx, "UPDATE agent SET fingerprint=next, next='', renewed=? WHERE next=?", now(), fingerprint)
		if err != nil {
			return err
		}
		if n, err := x.RowsAffected(); err != nil || n != 1 {
			return errors.Join(err, notConnected)
		}
		return vault.LogAction(ctx, tx, agentOf(host), msg.T("host: renewed its identity"), msg.M{})
	})
}

// announce records the identity the host is going to use. It must ask with the current one.
func (s *Server) announce(ctx context.Context, r *http.Request, fingerprint string) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 4<<10)
	host, err := s.hostOf(ctx, fingerprint)
	if err != nil {
		return err
	}
	var last string
	if err := s.b.QueryRowContext(ctx, "SELECT renewed FROM agent WHERE host=? AND renewed<>enrolled", host).Scan(&last); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if x, err := time.Parse(time.RFC3339, last); err == nil && time.Since(x).Abs() < renewalWait {
		return wait(msg.T("This host has just renewed its identity."))
	}
	p, err := ReadBody[struct{ Next string }](r)
	if err != nil {
		return err
	}
	if !channel.IsFingerprint(p.Next) {
		return denied(msg.T("The new identity is not valid."))
	}
	return s.b.Tx(ctx, func(tx *sql.Tx) error {
		x, err := tx.ExecContext(ctx, `UPDATE agent SET next=? WHERE fingerprint=?
			AND NOT EXISTS(SELECT 1 FROM agent WHERE fingerprint=? OR next=? AND fingerprint<>?)`, p.Next, fingerprint, p.Next, p.Next, fingerprint)
		if err != nil {
			return err
		}
		if n, err := x.RowsAffected(); err != nil || n != 1 {
			return errors.Join(err, denied(msg.T("The new identity could not be recorded.")))
		}
		return nil
	})
}

// recordServer remembers which of our identities the host talked to, to know when to discard the previous one.
func (s *Server) recordServer(ctx context.Context, fingerprint, name string) error {
	x := s.network.ids.Load()
	server := ""
	if name == channel.NameOf(x.current) {
		server = x.current
	} else if x.previous != "" && name == channel.NameOf(x.previous) {
		server = x.previous
	}
	_, err := s.b.ExecContext(ctx, "UPDATE agent SET server=? WHERE fingerprint=? AND server<>?", server, fingerprint, server)
	return err
}
