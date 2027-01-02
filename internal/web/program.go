package web

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"runtime"
	"sync"

	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/setup"
	"github.com/vcarulla/sugaar/internal/vault"
)

// Updating Sugaar itself, only when a person asks. A program built from the source is updated from there.

// Stages of an update.
const (
	updateWorking = "working"
	updateReady   = "ready" // installed: it is used after a restart
	updateFailed  = "failed"
)

type upgrade struct {
	sync.Mutex
	possible bool
	get      func(ctx context.Context, version, name string) ([]byte, error)
	install  func(ctx context.Context, version string, file []byte) error
	restart  func() error
	stage    string
	version  string
	err      *msg.M
}

// SelfUpdate allows updating from the page. restart opens the installed program again and closes this one.
func (s *Server) SelfUpdate(restart func() error) {
	s.upgrade.possible, s.upgrade.restart = true, restart
	s.upgrade.get, s.upgrade.install = feeds.Installer, setup.Update
}

func (s *Server) programState() map[string]any {
	u := &s.upgrade
	u.Lock()
	defer u.Unlock()
	return map[string]any{"possible": u.possible, "stage": u.stage, "version": u.version, "error": u.err}
}

// updateProgram installs the version being announced, and no other: the page cannot choose an older one.
func (s *Server) updateProgram(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct{ Version string }](r)
	if err != nil {
		return action, detail, err
	}
	last, err := s.newer(ctx, tx)
	if err != nil {
		return action, detail, err
	}
	u := &s.upgrade
	u.Lock()
	defer u.Unlock()
	if !u.possible || last == nil || last.Version != p.Version {
		return action, detail, errInvalid
	}
	if u.stage == updateWorking || u.stage == updateReady && u.version == last.Version {
		return action, detail, nil
	}
	u.stage, u.version, u.err = updateWorking, last.Version, nil
	s.wg.Go(func() { s.installVersion(s.background, last.Version) })
	return msg.T("Sugaar: asked to update it"), msg.Text(last.Version), nil
}

func (s *Server) installVersion(ctx context.Context, version string) {
	u := &s.upgrade
	file, err := u.get(ctx, version, setup.Installer(version, runtime.GOOS, runtime.GOARCH))
	if err == nil {
		err = u.install(ctx, version, file)
	}
	stage, action := updateReady, msg.T("Sugaar: updated")
	var failure *msg.M
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		slog.Error("update", "version", version, "error", err)
		m := msg.Of(err)
		stage, action, failure = updateFailed, msg.T("Sugaar: could not be updated"), &m
	}
	u.Lock()
	u.stage, u.err = stage, failure
	u.Unlock()
	if err := vault.LogAction(ctx, s.b, "", action, msg.Text(version)); err != nil {
		slog.Error("log", "error", err)
	}
}

// restartProgram is only for after an update.
func (s *Server) restartProgram(w http.ResponseWriter, _ *http.Request, _ *session) {
	u := &s.upgrade
	u.Lock()
	ready := u.possible && u.stage == updateReady
	u.Unlock()
	if !ready || s.quit == nil {
		fail(w, errInvalid)
		return
	}
	if err := u.restart(); err != nil {
		fail(w, err)
		return
	}
	respond(w, http.StatusOK, struct{}{})
	s.quit() // this answer still arrives: closing waits for it
}
