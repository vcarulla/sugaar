package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/schedule"
	"github.com/vcarulla/sugaar/internal/vault"
	"github.com/vcarulla/sugaar/internal/version"
)

// Which new versions of Sugaar are announced.
const (
	newsNone      = "none"
	newsImportant = "important" // big changes and security fixes
	newsAll       = "all"

	releasesKey  = "releases"  // the last ones seen
	dismissedKey = "dismissed" // nothing is said up to this version
	newsEvery    = 24 * time.Hour
)

var newsChoices = map[string]msg.M{
	newsNone:      msg.T("none"),
	newsImportant: msg.T("only the important ones"),
	newsAll:       msg.T("all"),
}

// Program says which version this is. Without a published one there is nothing to compare.
func (s *Server) Program(v, build string) { s.version, s.build = v, build }

// lookForReleases asks for the published versions once a day. Whoever updates the lists only by hand does not
// expect connections on their own, so it does not ask.
func (s *Server) lookForReleases(ctx context.Context, o options, t *turns, now time.Time) {
	if _, ok := version.ReadRelease(s.version); !ok || o.News == newsNone || o.Updates.Mode == schedule.Manual {
		return
	}
	if d := now.Sub(t.news); d >= 0 && d < newsEvery {
		return
	}
	t.news = now
	s.wg.Go(func() {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		rs, err := s.releases(ctx)
		if err == nil {
			err = s.saveReleases(ctx, rs)
		}
		if err != nil { // not being told of a new version is not a problem for the person
			slog.Debug("releases", "error", err)
		}
	})
}

func (s *Server) saveReleases(ctx context.Context, rs []feeds.Release) error {
	b, err := json.Marshal(rs)
	if err != nil {
		return err
	}
	before, err := setting(ctx, s.b, releasesKey)
	if err != nil || before == string(b) {
		return err
	}
	return setSetting(ctx, s.b, releasesKey, string(b))
}

// newer is the version to announce, or nil.
func (s *Server) newer(ctx context.Context, q vault.Querier) (*feeds.Release, error) {
	current, ok := version.ReadRelease(s.version)
	if !ok {
		return nil, nil
	}
	o, err := readOptions(ctx, q)
	if err != nil || o.News == newsNone {
		return nil, err
	}
	saved, err := setting(ctx, q, releasesKey)
	if err != nil || saved == "" {
		return nil, err
	}
	var rs []feeds.Release
	if err := json.Unmarshal([]byte(saved), &rs); err != nil {
		return nil, err
	}
	dismissed, err := setting(ctx, q, dismissedKey)
	if err != nil {
		return nil, err
	}
	seen, _ := version.ReadRelease(dismissed)
	var last version.Release
	announce, security := false, false
	for _, r := range rs {
		v, ok := version.ReadRelease(r.Version)
		if !ok || v.Compare(current) <= 0 {
			continue
		}
		if v.Compare(last) > 0 {
			last = v
		}
		// The one offered is always the last: it has what the others fixed.
		security = security || r.Security
		if v.Compare(seen) > 0 && (o.News == newsAll || r.Security || current.Big(v)) {
			announce = true
		}
	}
	if !announce {
		return nil, nil
	}
	return &feeds.Release{Version: last.String(), Security: security}, nil
}

// dismissNews stops announcing up to the version that was being shown.
func dismissNews(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct{ Version string }](r)
	if err != nil {
		return action, detail, err
	}
	v, ok := version.ReadRelease(p.Version)
	if !ok {
		return action, detail, errInvalid
	}
	return action, detail, setSetting(ctx, tx, dismissedKey, v.String())
}
