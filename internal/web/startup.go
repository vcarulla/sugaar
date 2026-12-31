package web

import (
	"context"
	"database/sql"
	"net/http"

	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/setup"
)

// startup opens Sugaar when someone signs in to the computer. Only an installed one can do it: the others
// may not be in the same place tomorrow.
type startup struct {
	possible func() bool
	is       func() bool
	set      func(bool) error
}

var installedStartup = startup{setup.Installed, setup.AtLogin, setup.SetAtLogin}

// startupState is nil when it cannot be chosen.
func (s *Server) startupState() *bool {
	if !s.startup.possible() {
		return nil
	}
	on := s.startup.is()
	return &on
}

func (s *Server) changeStartup(_ context.Context, _ *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct{ On *bool }](r)
	if err != nil {
		return action, detail, err
	}
	if p.On == nil || !s.startup.possible() {
		return action, detail, errInvalid
	}
	if s.startup.is() == *p.On {
		return action, detail, nil
	}
	if err := s.startup.set(*p.On); err != nil {
		return action, detail, err
	}
	if *p.On {
		return msg.T("settings: open with the computer"), msg.T("Yes"), nil
	}
	return msg.T("settings: open with the computer"), msg.T("No"), nil
}
