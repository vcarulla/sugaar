package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/feeds"
	"github.com/vcarulla/sugaar/internal/intake"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/report"
	"github.com/vcarulla/sugaar/internal/texts"
	"github.com/vcarulla/sugaar/internal/vault"
)

// The computer where Sugaar runs reads itself: it needs no agent, code or port.

const skippedKey = "local_skipped"

// hasList says whether the product list, where programs are looked up, is there. It is built at the
// end of the first download.
func (s *Server) hasList(ctx context.Context) bool {
	var n int
	err := s.b.QueryRowContext(ctx, "SELECT count(*) FROM meta WHERE key='index'").Scan(&n)
	return err == nil && n > 0
}

// local gives the name of this computer, or empty, and what was chosen not to watch.
func local(ctx context.Context, q vault.Querier) (host, seen string, skipped []string, err error) {
	err = q.QueryRowContext(ctx, "SELECT host, seen FROM agent WHERE fingerprint=?", intake.LocalFingerprint).Scan(&host, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil, nil
	} else if err != nil {
		return "", "", nil, err
	}
	v, err := setting(ctx, q, skippedKey)
	if err == nil && v != "" {
		err = json.Unmarshal([]byte(v), &skipped)
	}
	return host, seen, skipped, err
}

func (s *Server) readLocal(ctx context.Context) (*report.Report, error) {
	if _, busy := s.network.inProgress.LoadOrStore(intake.LocalFingerprint, true); busy {
		return nil, wait(msg.T("This computer is already being checked."))
	}
	defer s.network.inProgress.Delete(intake.LocalFingerprint)
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	i, err := s.reader(ctx, "")
	if err != nil {
		slog.Error("this computer", "error", err)
		return nil, msg.E("This computer could not be checked: {err}", "err", err)
	}
	return i, nil
}

type found struct {
	Origin  string `json:"origin"`
	Title   string `json:"title"` // its name on the computer
	Name    string `json:"name"`  // its name in the lists
	Version string `json:"version"`
	Skipped bool   `json:"skipped"`
}

// reviewLocal reads this computer and tells what it found. It saves nothing.
func (s *Server) reviewLocal(ctx context.Context) (map[string]any, error) {
	i, err := s.readLocal(ctx)
	if err != nil {
		return nil, err
	}
	host, _, skipped, err := local(ctx, s.b)
	if err != nil {
		return nil, err
	}
	present, err := intake.Currents(ctx, s.b, host)
	if err == nil {
		err = intake.Resolve(ctx, s.b, i, present)
	}
	if err != nil {
		return nil, err
	}
	skip := map[string]bool{}
	for _, o := range skipped {
		skip[o] = true
	}
	xs := []found{}
	for _, p := range i.Products {
		if !p.Active && present[p.Origin] == "" {
			continue // a stopped container is not added on its own
		}
		n, err := feeds.Name(ctx, s.b, p.Name)
		if err != nil {
			return nil, err
		}
		xs = append(xs, found{p.Origin, p.Title, n, p.Version, skip[p.Origin]})
	}
	packages := 0
	if i.Place != nil {
		packages = len(i.Place.Packages) + len(i.Place.Loose)
	}
	uncatalogued := i.Uncatalogued
	if uncatalogued == nil {
		uncatalogued = []string{}
	}
	suggested := host
	if suggested == "" {
		suggested = computerName()
	}
	return map[string]any{"host": suggested, "saved": host != "", "products": xs, "uncatalogued": uncatalogued,
		"notices": i.Notices, "packages": packages, "windows": strings.HasPrefix(i.Platform, "windows/"), "has_list": s.hasList(ctx)}, nil
}

func computerName() string {
	n, _ := os.Hostname()
	n, _, _ = strings.Cut(n, ".")
	if !hostShape.MatchString(n) {
		return "This computer"
	}
	return n
}

func (s *Server) saveLocal(r *http.Request, user string) error {
	p, err := ReadBody[struct {
		Host, Environment string
		Skip              []string
	}](r)
	if err != nil {
		return err
	}
	p.Host, p.Environment = texts.Clean(p.Host), texts.Clean(p.Environment)
	if !hostShape.MatchString(p.Host) {
		return msg.E("The host name can have letters, numbers, spaces, dots and hyphens.")
	}
	if err := texts.Measure(msg.T("environment"), p.Environment, texts.Environment); err != nil {
		return err
	}
	if len(p.Skip) > maxBatch || slices.ContainsFunc(p.Skip, func(s string) bool { return len(s) > texts.Origin }) {
		return errInvalid
	}
	ctx := r.Context()
	i, err := s.readLocal(ctx) // before recording it: if it cannot be read, nothing is left half done
	if err != nil {
		return err
	}
	skip, err := json.Marshal(p.Skip)
	if err != nil {
		return err
	}
	err = s.b.Tx(ctx, func(tx *sql.Tx) error {
		var fingerprint string
		err := tx.QueryRowContext(ctx, "SELECT fingerprint FROM agent WHERE host=?", p.Host).Scan(&fingerprint)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if fingerprint != "" && fingerprint != intake.LocalFingerprint {
			return msg.E("There is already a connected host with that name. Choose another.")
		}
		before, _, _, err := local(ctx, tx)
		if err != nil {
			return err
		}
		if before != "" && before != p.Host {
			return msg.E("This computer is already saved as «{host}».", "host", before)
		}
		if before == "" {
			if _, err := tx.ExecContext(ctx, "INSERT INTO agent VALUES(?,?,?,'','','','','','','','','')", p.Host, intake.LocalFingerprint, now()); err != nil {
				return err
			}
			if err := vault.LogAction(ctx, tx, user, msg.T("host: added this computer"), msg.Text(p.Host)); err != nil {
				return err
			}
		}
		if p.Environment != "" {
			if err := model.SetEnvironment(ctx, tx, p.Host, p.Environment); err != nil {
				return err
			}
		}
		return setSetting(ctx, tx, skippedKey, string(skip))
	})
	if err != nil {
		return err
	}
	return s.apply(ctx, p.Host, intake.LocalFingerprint, i, p.Skip)
}

// rereadLocal checks this computer again if that much time has passed. It says whether it did.
func (s *Server) rereadLocal(ctx context.Context, each time.Duration) bool {
	host, seen, skipped, err := local(ctx, s.b)
	if err != nil {
		slog.Error("this computer", "error", err)
		return false
	}
	v, _ := time.Parse(time.RFC3339, seen)
	if host == "" || time.Since(v) < each {
		return false
	}
	i, err := s.readLocal(ctx)
	if err == nil {
		err = s.apply(ctx, host, intake.LocalFingerprint, i, skipped)
	}
	if err != nil {
		slog.Error("this computer", "error", err)
	}
	return err == nil
}
