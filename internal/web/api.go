package web

import (
	"context"
	"database/sql"
	"net/http"
	"net/url"
	"strings"

	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

const maxBatch = 2000

// private are the routes that need a session.
func (s *Server) private(m *http.ServeMux) {
	with := func(path string, active bool, f func(http.ResponseWriter, *http.Request, *session)) {
		m.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			x := s.access.who(r, active)
			if x == nil {
				respond(w, http.StatusUnauthorized, map[string]any{"error": msg.T("You need to sign in again.")})
				return
			}
			f(w, r, x)
		})
	}
	// value answers what it is asked for. A route that is not active does not count as someone using the page.
	value := func(path string, active bool, f func(r *http.Request, user string) (any, error)) {
		with(path, active, func(w http.ResponseWriter, r *http.Request, x *session) {
			v, err := f(r, x.user)
			if err != nil {
				fail(w, err)
				return
			}
			respond(w, http.StatusOK, v)
		})
	}
	state := func(r *http.Request, user string) (any, error) { return s.state(r.Context(), user) }
	// act does something and answers how everything ended up.
	act := func(path string, f func(r *http.Request, user string) error) {
		value(path, true, func(r *http.Request, user string) (any, error) {
			if err := f(r, user); err != nil {
				return nil, err
			}
			return state(r, user)
		})
	}
	change := func(path string, f change) {
		act("POST "+path, func(r *http.Request, user string) error { return s.change(r, user, f) })
	}

	value("GET /api/state", true, state)
	value("GET /api/refresh", false, state) // the page asks on its own: it does not count as activity
	// The page asks for what it is showing, and asks again on its own when the data changes.
	for prefix, active := range map[string]bool{"/api/": true, "/api/refresh/": false} {
		value("GET "+prefix+"findings", active, query(s.findings))
		value("GET "+prefix+"host", active, query(s.hostFindings))
		value("GET "+prefix+"fixed", active, query(s.fixed))
	}
	value("GET /api/findings/keys", true, query(s.findingKeys))
	value("GET /api/findings/export", true, query(s.findingsExport))
	value("GET /api/fixed/export", true, query(s.fixedExport))
	value("GET /api/vulnerability", true, query(s.vulnerability))
	value("GET /api/products", true, func(r *http.Request, _ string) (any, error) {
		return feeds.Search(r.Context(), s.b, r.URL.Query().Get("q"))
	})

	value("GET /api/task", false, func(r *http.Request, _ string) (any, error) {
		m, err := s.pageMarks(r.Context(), s.b)
		return struct {
			Task
			marks
		}{s.readTask(), m}, err
	})
	with("POST /api/update", true, func(w http.ResponseWriter, r *http.Request, x *session) {
		p, err := ReadBody[struct {
			Force  bool
			Accept []string
		}](r)
		if err == nil && len(p.Accept) > 0 {
			err = vault.LogAction(r.Context(), s.b, x.user, msg.T("sources: accepted an abrupt change"), msg.Text(strings.Join(p.Accept, ", ")))
		}
		if err != nil {
			fail(w, err)
			return
		}
		code := http.StatusAccepted
		if !s.Update(p.Force, p.Accept) {
			code = http.StatusConflict
		}
		respond(w, code, s.readTask())
	})
	act("POST /api/sources", s.adjustSource)
	act("POST /api/sources/custom", s.addCustom)
	change("/api/sources/custom/remove", removeCustom)

	change("/api/inventory", edit(inventoryKind))
	change("/api/inventory/batch", inventoryBatch)
	value("POST /api/import/review", true, s.reviewImport)
	change("/api/import", importRows)
	change("/api/decisions", edit(decisionKind))
	change("/api/decisions/batch", decisionsBatch)
	change("/api/card", saveCard)

	value("POST /api/local/review", true, func(r *http.Request, _ string) (any, error) { return s.reviewLocal(r.Context()) })
	act("POST /api/local/save", s.saveLocal)
	value("POST /api/agents/invite", true, func(r *http.Request, user string) (any, error) { return s.invite(r, user, false) })
	// The page does it on its own: it is not activity.
	value("POST /api/agents/invite/renew", false, func(r *http.Request, user string) (any, error) { return s.invite(r, user, true) })
	act("POST /api/agents/open", s.receiveReports)
	act("POST /api/agents/close", s.pauseReports)
	change("/api/agents/remove", removeAgent)
	change("/api/agents/pace", changePace)
	change("/api/agents/ask", s.askReport)
	change("/api/suspicions/review", reviewSuspicion)

	act("POST /api/settings", func(r *http.Request, user string) error {
		if err := s.change(r, user, s.changeOptions); err != nil {
			return err
		}
		s.applyIdle(r.Context())
		return nil
	})
	act("POST /api/settings/view", s.changeView)
	change("/api/news/dismiss", dismissNews)
	change("/api/program/update", s.updateProgram)
	with("POST /api/program/restart", true, s.restartProgram)
	change("/api/settings/startup", s.changeStartup)
	change("/api/settings/environments", changeEnvironments)
	act("POST /api/language", s.chooseLanguage)
	value("POST /api/languages", true, s.addLanguage)
	change("/api/languages/include", includeLanguage)
	change("/api/languages/remove", removeLanguage)
	with("POST /api/password", true, func(w http.ResponseWriter, r *http.Request, x *session) {
		p, err := ReadBody[struct{ Current, New string }](r)
		if err == nil {
			err = s.access.changePassword(r.Context(), x, p.Current, p.New)
		}
		if err != nil {
			fail(w, err)
			return
		}
		respond(w, http.StatusOK, struct{}{})
	})
	change("/api/addons", s.changeAddons)
	value("POST /api/addons/{id}/{action}", true, func(r *http.Request, user string) (any, error) {
		if d, err := s.doAddon(r, user); err != nil || d != nil {
			return d, err
		}
		return state(r, user)
	})
	value("POST /api/log/export", true, s.exportLog)
	with("POST /api/quit", true, func(w http.ResponseWriter, _ *http.Request, _ *session) {
		if s.quit == nil {
			fail(w, errInvalid)
			return
		}
		respond(w, http.StatusOK, struct{}{})
		s.quit() // this answer still arrives: closing waits for it
	})
}

// change does something in a transaction and tells what it did, for the log.
type change func(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error)

func (s *Server) change(r *http.Request, user string, f change) error {
	return s.b.Tx(r.Context(), func(tx *sql.Tx) error {
		action, detail, err := f(r.Context(), tx, r)
		if err != nil || action.Empty() { // empty: nothing changed, do not clutter the log
			return err
		}
		return vault.LogAction(r.Context(), tx, user, action, detail)
	})
}

// query reads what comes in the address.
func query(f func(ctx context.Context, q url.Values, user string) (any, error)) func(*http.Request, string) (any, error) {
	return func(r *http.Request, user string) (any, error) {
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			return nil, errInvalid
		}
		for k, vs := range q {
			if len(vs) > 1 || len(k) > 20 || len(vs[0]) > 400 {
				return nil, errInvalid
			}
		}
		return f(r.Context(), q, user)
	}
}
