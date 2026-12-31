package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

// Signs that a host is not who it claims to be, or does not tell the truth. They only warn: whoever
// controls a host and lies carefully leaves none.

type suspicion struct {
	ID     int64  `json:"id"`
	Time   string `json:"time"`
	Host   string `json:"host"`
	Kind   string `json:"kind"`
	Detail msg.M  `json:"detail"`
	Times  int    `json:"times"`
}

// inWords, for the log.
var inWords = map[string]msg.M{"identity": msg.T("an old identity was used"), "address": msg.T("reports from another address"),
	"missing": msg.T("many programs disappeared"), "downgraded": msg.T("there are older versions than before"), "system": msg.T("changed operating system")}

// maxSigns kept in one suspicion.
const maxSigns = 20

func signs(s string) (ms []msg.M) {
	_ = json.Unmarshal([]byte(s), &ms)
	return ms
}

func suspicions(ctx context.Context, q vault.Querier) ([]suspicion, error) {
	return vault.Read(ctx, q, "SELECT id, time, host, kind, detail, times FROM suspicion ORDER BY time DESC, id DESC",
		func(r *sql.Rows, x *suspicion) error {
			var detail string
			err := r.Scan(&x.ID, &x.Time, &x.Host, &x.Kind, &detail, &x.Times)
			x.Detail = msg.Join("; ", signs(detail)...)
			return err
		})
}

// suspect records a sign. Until someone reviews it, repeated ones add up to the same.
func suspect(ctx context.Context, tx *sql.Tx, host, kind string, detail msg.M) error {
	var previous string
	err := tx.QueryRowContext(ctx, "SELECT detail FROM suspicion WHERE host=? AND kind=?", host, kind).Scan(&previous)
	if errors.Is(err, sql.ErrNoRows) {
		first := []msg.M{}
		what := msg.T("{host}: {what}", "host", host, "what", inWords[kind])
		if !detail.Empty() {
			first = append(first, detail)
			what = msg.Join(". ", what, detail)
		}
		b, err := json.Marshal(first)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO suspicion(time, host, kind, detail, times) VALUES(?,?,?,?,1)", now(), host, kind, string(b)); err != nil {
			return err
		}
		return vault.LogAction(ctx, tx, "Sugaar", msg.T("host: something to review"), what)
	}
	if err != nil {
		return err
	}
	all := signs(previous)
	if !detail.Empty() && len(all) < maxSigns && !slices.ContainsFunc(all, func(m msg.M) bool { return m.Store() == detail.Store() }) {
		all = append(all, detail)
	}
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE suspicion SET time=?, detail=?, times=times+1 WHERE host=? AND kind=?", now(), string(b), host, kind)
	return err
}

func reviewSuspicion(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct {
		ID         int64
		Times      int
		Host, Kind string
	}](r)
	if err != nil {
		return action, detail, err
	}
	// With the number of times: if it happened again while being looked at, it must be seen again.
	err = tx.QueryRowContext(ctx, "DELETE FROM suspicion WHERE id=? AND times=? RETURNING host, kind", p.ID, p.Times).Scan(&p.Host, &p.Kind)
	if errors.Is(err, sql.ErrNoRows) {
		return action, detail, model.ErrChange
	}
	return msg.T("host: reviewed a warning"), msg.T("{host}: {what}", "host", p.Host, "what", inWords[p.Kind]), err
}

// retire remembers the identity the host is about to leave.
func retire(ctx context.Context, tx *sql.Tx, host string) error {
	_, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO old_fingerprint SELECT fingerprint, host, ? FROM agent WHERE host=? AND fingerprint<>'local'",
		time.Now().Unix(), host)
	return err
}

// A report already on its way when the identity changed is not suspicious.
const oldMargin = 10 * time.Minute

func (s *Server) checkOld(ctx context.Context, fingerprint string) error {
	var host string
	err := s.b.QueryRowContext(ctx, "SELECT host FROM old_fingerprint WHERE fingerprint=? AND until<?", fingerprint, time.Now().Add(-oldMargin).Unix()).Scan(&host)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	return s.b.Tx(ctx, func(tx *sql.Tx) error { return suspect(ctx, tx, host, "identity", msg.M{}) })
}

const maxAddresses = 10

// recordAddress remembers where each host reports from, and warns if it is a new place.
func (s *Server) recordAddress(ctx context.Context, host, fingerprint, remote string) error {
	ip, _, err := net.SplitHostPort(remote)
	if err != nil {
		return err
	}
	return s.b.Tx(ctx, func(tx *sql.Tx) error {
		var together string
		err := tx.QueryRowContext(ctx, "SELECT addresses FROM agent WHERE fingerprint=?", fingerprint).Scan(&together)
		if errors.Is(err, sql.ErrNoRows) {
			return nil // it was just removed
		} else if err != nil {
			return err
		}
		known := strings.Fields(together)
		if len(known) > 0 && known[len(known)-1] == ip {
			return nil
		}
		if len(known) > 0 && !slices.Contains(known, ip) {
			if err := suspect(ctx, tx, host, "address", msg.T("from {old} to {new}", "old", known[len(known)-1], "new", ip)); err != nil {
				return err
			}
		}
		// The last one is the most recent.
		known = append(slices.DeleteFunc(known, func(x string) bool { return x == ip }), ip)
		known = known[max(0, len(known)-maxAddresses):]
		_, err = tx.ExecContext(ctx, "UPDATE agent SET addresses=? WHERE fingerprint=?", strings.Join(known, " "), fingerprint)
		return err
	})
}
