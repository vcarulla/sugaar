package web

import (
	"cmp"
	"context"
	"database/sql"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/vcarulla/sugaar/internal/channel"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/report"
)

// How often each host reports, and asking one for a report now. Sugaar never calls a host: its agent asks.

func paceText(minutes int) msg.M {
	if minutes < 60 {
		return msg.T("every minute|every {n} minutes", "n", minutes)
	}
	return msg.T("every hour|every {n} hours", "n", minutes/60)
}

// paceOf is how many minutes a connected host lets pass between reports. The earlier agents cannot be told.
func paceOf(a report.Agent, o options) int {
	if !a.Listens {
		return channel.DefaultPace
	}
	return cmp.Or(a.Every, o.Reports)
}

// check is what an agent asks between reports. The answer goes in the headers.
func (s *Server) check(ctx context.Context, _ *http.Request, fingerprint string) error {
	_, err := s.hostOf(ctx, fingerprint)
	if err == nil {
		recognize(ctx)
	}
	return err
}

func (s *Server) tellPace(ctx context.Context, h http.Header, fingerprint string) error {
	o, err := readOptions(ctx, s.b)
	if err != nil {
		return err
	}
	every, asked := 0, int64(0)
	if err := s.b.QueryRowContext(ctx, "SELECT coalesce(every, 0), coalesce(asked, 0) FROM agent LEFT JOIN pace USING(host) WHERE fingerprint=?",
		fingerprint).Scan(&every, &asked); err != nil {
		return err
	}
	if every == 0 {
		every = o.Reports
	}
	h.Set(channel.PaceHeader, strconv.Itoa(every))
	if asked > 0 {
		h.Set(channel.AskedHeader, "1")
	}
	return nil
}

// recordPace notes whether the agent understands the pace. What was asked before it began reporting is done.
func (s *Server) recordPace(ctx context.Context, host string, listens bool, began time.Time) error {
	_, err := s.b.ExecContext(ctx, `INSERT INTO pace(host, listens) VALUES(?1, ?2) ON CONFLICT(host) DO UPDATE
		SET listens=?2, asked=CASE WHEN asked<=?3 THEN 0 ELSE asked END WHERE listens<>?2 OR asked>0`, host, listens, began.Unix())
	return err
}

// reports says whether a host has an agent, and whether that agent can be told something.
func reports(ctx context.Context, tx *sql.Tx, host string) (listens bool, err error) {
	as, err := report.Agents(ctx, tx)
	if err != nil {
		return false, err
	}
	i := slices.IndexFunc(as, func(a report.Agent) bool { return a.Host == host && !a.Local })
	if i < 0 {
		return false, model.ErrChange
	}
	return as[i].Listens, nil
}

var oldAgent = msg.E("The agent of this host is from an earlier version: update it first.")

func changePace(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct {
		Host  string
		Every int
	}](r)
	if err != nil {
		return action, detail, err
	}
	if p.Every != 0 && !slices.Contains(channel.Paces, p.Every) {
		return action, detail, errInvalid
	}
	listens, err := reports(ctx, tx, p.Host)
	if err != nil {
		return action, detail, err
	}
	if !listens {
		return action, detail, oldAgent
	}
	x, err := tx.ExecContext(ctx, "UPDATE pace SET every=? WHERE host=? AND every<>?", p.Every, p.Host, p.Every)
	if err != nil {
		return action, detail, err
	}
	if n, err := x.RowsAffected(); err != nil || n == 0 {
		return action, detail, err
	}
	value := msg.T("like the others")
	if p.Every > 0 {
		value = paceText(p.Every)
	}
	return msg.T("host: changed how often it reports"), msg.T("{what}: {value}", "what", p.Host, "value", value), nil
}

func (s *Server) askReport(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct{ Host string }](r)
	if err != nil {
		return action, detail, err
	}
	listens, err := reports(ctx, tx, p.Host)
	if err != nil {
		return action, detail, err
	}
	if !listens {
		return action, detail, oldAgent
	}
	s.network.mu.Lock()
	port := s.network.port
	s.network.mu.Unlock()
	if port == 0 {
		return action, detail, msg.E("Reports are paused: receive them again first.")
	}
	x, err := tx.ExecContext(ctx, "UPDATE pace SET asked=? WHERE host=? AND asked=0", time.Now().Unix(), p.Host)
	if err != nil {
		return action, detail, err
	}
	if n, err := x.RowsAffected(); err != nil || n == 0 { // already asked
		return action, detail, err
	}
	return msg.T("host: asked for a report"), msg.Text(p.Host), nil
}
