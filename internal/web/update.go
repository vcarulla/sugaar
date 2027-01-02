package web

import (
	"context"
	"database/sql"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/match"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/schedule"
	"github.com/vcarulla/sugaar/internal/vault"
)

// Keeping the lists and this computer up to date.

type Task struct {
	What    string  `json:"what"`
	Active  bool    `json:"active"`
	Done    int     `json:"done"`
	Total   int     `json:"total"`
	Lines   []msg.M `json:"lines"`
	Errors  []msg.M `json:"errors"`
	Offline bool    `json:"offline"`
}

func newTask() Task { return Task{What: "data", Lines: []msg.M{}, Errors: []msg.M{}} }

func (s *Server) readTask() Task {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.task
	t.Lines, t.Errors = slices.Clone(t.Lines), slices.Clone(t.Errors)
	return t
}

// Update starts downloading what is out of date. It returns false if one is already running.
func (s *Server) Update(force bool, accept []string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.task.Active || s.background.Err() != nil {
		return false
	}
	s.task = newTask()
	s.task.Active = true
	began := time.Now()
	s.wg.Go(func() {
		notify := func(l msg.M) {
			s.mu.Lock()
			s.task.Lines = append(s.task.Lines, l)
			s.mu.Unlock()
		}
		progress := func(i, n int) {
			s.mu.Lock()
			s.task.Done, s.task.Total = i, n
			s.mu.Unlock()
		}
		noList := !s.hasList(s.background)
		errs, err := s.download(s.background, s.b, force, accept, notify, progress)
		// Only with the list can installed programs be recognized: read and evaluate again.
		if err == nil && noList && s.hasList(s.background) && s.rereadLocal(s.background, 0) {
			s.mu.Lock()
			s.again = false // this second time already includes what changed
			s.mu.Unlock()
			var more []msg.M
			more, err = s.download(s.background, s.b, false, nil, notify, progress)
			errs = append(errs, more...)
		}
		if err != nil {
			errs = append(errs, msg.Of(err))
		}
		offline := slices.ContainsFunc(errs, func(m msg.M) bool { return m.ID == feeds.NoInternet.ID })
		s.updated(began, errs, offline)
		s.mu.Lock()
		s.task.Active, s.task.Errors, s.task.Offline = false, append(s.task.Errors, errs...), offline
		more := s.again
		s.again = false
		s.mu.Unlock()
		if more {
			s.Update(false, nil)
		}
	})
	return true
}

// hostChanged downloads the lists that a new system may need, without waiting for the next turn: until
// they arrive, its patches are not assessed.
func (s *Server) hostChanged(ctx context.Context) {
	if !s.automatic(ctx) {
		return
	}
	s.mu.Lock()
	s.again = s.task.Active // the one running began without it
	active := s.again
	s.mu.Unlock()
	if !active {
		s.Update(false, nil)
	}
}

// KeepUpToDate downloads the lists and checks this computer when the settings say so.
func (s *Server) KeepUpToDate(ctx context.Context) {
	var t turns
	for {
		s.turn(ctx, &t, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

// UpdateAll downloads what is out of date for the inventory and saves the snapshot of the day.
func UpdateAll(ctx context.Context, b *vault.Vault, force bool, accept []string, notify func(msg.M), progress func(int, int)) ([]msg.M, error) {
	t, err := model.Read(ctx, b)
	if err != nil {
		return nil, err
	}
	p := feeds.Request{Force: force, Accept: accept, Notify: notify, Progress: progress}
	for _, l := range t.Places {
		if d := [2]string{l.Distro, l.Version}; !slices.Contains(p.Distros, d) {
			p.Distros = append(p.Distros, d)
		}
	}
	slices.SortFunc(p.Distros, func(a, b [2]string) int { return strings.Compare(a[0]+a[1], b[0]+b[1]) })
	errs, err := feeds.Update(ctx, b, p)
	if err != nil {
		return errs, err
	}
	// It reads everything again: the inventory may have changed during the download.
	return errs, snapshotOf(ctx, b, model.Today())
}

// saveSnapshot records today's pending vulnerabilities, to see what changes from one day to the next.
func saveSnapshot(ctx context.Context, tx *sql.Tx, hs []match.Finding, today string) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM snapshot WHERE day=?", today); err != nil {
		return err
	}
	for _, h := range hs { // they come by priority: the first one counts
		if h.Decision != "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO snapshot VALUES(?,?,?,?,?)", today, h.CVE, h.Product, h.Version, h.Priority); err != nil {
			return err
		}
	}
	// Each day's summary stays forever; the detail, a month. The last two always stay, to compare.
	for _, q := range []string{"DELETE FROM day_summary WHERE day=?1",
		"INSERT INTO day_summary SELECT day, priority, count(*) FROM snapshot WHERE day=?1 GROUP BY 1, 2",
		"DELETE FROM snapshot WHERE day<date(?1, '-30 days') AND day NOT IN (SELECT DISTINCT day FROM day_summary ORDER BY day DESC LIMIT 2)"} {
		if _, err := tx.ExecContext(ctx, q, today); err != nil {
			return err
		}
	}
	return nil
}

func lastUpdate(ctx context.Context, q vault.Querier) (time.Time, error) {
	v, err := setting(ctx, q, updatedKey)
	t, _ := time.Parse(time.RFC3339, v)
	return t, err
}

// turns is what the loop remembers between one minute and the next.
type turns struct {
	update, review time.Time // last attempt
	news           time.Time // when new versions of Sugaar were last looked for
	snapshot       string    // day of the last snapshot
}

// again tells whether to look at a task once more: a while after the last attempt, or before if the
// time chosen came after it.
func again(s schedule.S, attempt, now time.Time) bool {
	return now.Sub(attempt) >= retryEvery || now.Before(attempt) || s.Due(attempt, now)
}

// turn does what is due at this moment.
func (s *Server) turn(ctx context.Context, t *turns, now time.Time) {
	o, err := readOptions(ctx, s.b)
	if err != nil {
		slog.Error("settings", "error", err)
		return
	}
	s.lookForReleases(ctx, o, t, now)
	if again(o.Review, t.review, now) {
		_, seen, _, err := local(ctx, s.b)
		last, _ := time.Parse(time.RFC3339, seen)
		if err != nil {
			slog.Error("this computer", "error", err)
		} else if o.Review.Mode == schedule.Auto || o.Review.Due(last, now) {
			every := time.Duration(0)
			// When it opens it always looks: a new version may read more things.
			if o.Review.Mode == schedule.Auto && !t.review.IsZero() {
				every = time.Duration(o.Reports) * time.Minute // like the other hosts
			}
			t.review = now
			s.rereadLocal(ctx, every)
		}
	}
	if again(o.Updates, t.update, now) {
		last, err := lastUpdate(ctx, s.b)
		if err != nil {
			slog.Error("settings", "error", err)
		} else if o.Updates.Mode == schedule.Auto || o.Updates.Due(last, now) {
			t.update = now
			s.Update(false, nil)
			return
		}
	}
	// Days without a download also go in the history.
	if today := now.Format(time.DateOnly); t.snapshot != today && !s.readTask().Active && s.hasList(ctx) {
		if err := snapshotOf(ctx, s.b, today); err != nil {
			slog.Error("history", "error", err)
		}
		t.snapshot = today
	}
}

// updated records how a download ended. With an error it is tried again in a while, a few times.
// Without a connection there was no attempt.
func (s *Server) updated(began time.Time, errs []msg.M, offline bool) {
	s.mu.Lock()
	if len(errs) == 0 {
		s.tries = 0
	} else if !offline {
		s.tries++
	}
	done := !offline && (len(errs) == 0 || s.tries >= maxTries)
	if done {
		s.tries = 0
	}
	s.mu.Unlock()
	if !done {
		return
	}
	if err := setSetting(s.background, s.b, updatedKey, began.Format(time.RFC3339)); err != nil && s.background.Err() == nil {
		slog.Error("settings", "error", err)
	}
}

func (s *Server) automatic(ctx context.Context) bool {
	o, err := readOptions(ctx, s.b)
	return err == nil && !s.manual && o.Updates.Mode == schedule.Auto
}

// snapshotOf saves today's pending vulnerabilities with the data at hand.
func snapshotOf(ctx context.Context, b *vault.Vault, today string) error {
	return b.Tx(ctx, func(tx *sql.Tx) error {
		t, err := model.Read(ctx, tx)
		if err != nil {
			return err
		}
		hs, err := match.MatchAll(ctx, tx, t, today)
		if err != nil {
			return err
		}
		if err := settleFixed(ctx, tx, t, hs, "", today); err != nil {
			return err
		}
		return saveSnapshot(ctx, tx, hs, today)
	})
}
