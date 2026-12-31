// Package agent reports the versions of this host to a Sugaar server.
//
// It only sends. From the answer it looks at whether it went well and whether the server renewed its
// identity: there is no way to give it orders.
package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/vcarulla/sugaar/internal/channel"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/report"
)

const (
	every = 6 * time.Hour
	file  = "agent.json"
)

// ErrNotJoined: it still needs the code.
var ErrNotJoined = msg.E("This host is not connected yet: use «sugaar agent install»")

type state struct {
	Addresses []string  `json:"addresses"`
	Server    string    `json:"server"`
	Identity  string    `json:"identity"` // private key: the file belongs to the agent alone
	From      time.Time `json:"from"`

	// Renewal in progress. The old one is only discarded once the new one worked, so that a cut at any
	// point does not leave the host out.
	Fresh     string `json:"new,omitempty"`
	NewServer string `json:"new_server,omitempty"`
}

// rejection is what the server answered instead of accepting.
type rejection struct {
	code int
	text msg.M
}

func (r rejection) Error() string { return r.text.String() }
func (r rejection) Unwrap() error { return &r.text }

// explain turns an error into a message, keeping what can be translated inside it.
func explain(err error) msg.M {
	if m, ok := err.(*msg.M); ok {
		return *m
	}
	if many, ok := err.(interface{ Unwrap() []error }); ok {
		var ms []msg.M
		for _, e := range many.Unwrap() {
			ms = append(ms, explain(e))
		}
		return msg.Join("; ", ms...)
	}
	if m, ok := msg.For(err); ok {
		var u *url.Error // of several addresses, which one
		if errors.As(err, &u) {
			if a, e := url.Parse(u.URL); e == nil {
				return msg.Join(": ", msg.Text(a.Host), m)
			}
		}
		return m
	}
	return msg.Text(err.Error())
}

// answer reads the reason from the server. It is not trusted to print just anything.
func answer(r *http.Response) msg.M {
	var a struct{ Error msg.M }
	err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&a)
	odd := false
	a.Error.Map(func(s string) string {
		odd = odd || strings.ContainsFunc(s, func(x rune) bool { return !unicode.IsPrint(x) })
		return s
	})
	if err != nil || odd || a.Error.Empty() {
		return msg.T("The server answered {status}", "status", r.Status)
	}
	return a.Error
}

// send also returns the fingerprint the server says it has now.
func (e state) send(ctx context.Context, path string, x any) (current string, err error) {
	body, err := json.Marshal(x)
	if err != nil {
		return "", err
	}
	conf, err := channel.FromAgent(e.Identity, e.Server)
	if err != nil {
		return "", err
	}
	t := &http.Transport{TLSClientConfig: conf, Proxy: nil, DisableKeepAlives: true}
	c := &http.Client{Transport: t, Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var errs []error
	for _, d := range e.Addresses {
		p, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+d+path, bytes.NewReader(body))
		if err != nil {
			return "", err
		}
		p.Header.Set("Content-Type", "application/json")
		r, err := c.Do(p)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		defer r.Body.Close()
		if r.StatusCode == http.StatusNoContent {
			return r.Header.Get(channel.Header), nil
		}
		return "", rejection{r.StatusCode, answer(r)}
	}
	return "", errors.Join(errs...)
}

// Join redeems the code and leaves the identity in the folder, which must already be private.
func Join(ctx context.Context, folder, code string) error {
	c, err := channel.ReadCode(code)
	if err != nil {
		return err
	}
	e := state{Addresses: c.Addresses, Server: c.Server, From: time.Now()}
	if e.Identity, err = channel.NewIdentity(); err != nil {
		return err
	}
	// Saved first: if the code were used and then the disk failed, another one would be needed.
	fresh, err := e.prepare(folder)
	if err != nil {
		return err
	}
	if _, err := e.send(ctx, channel.JoinPath, map[string]string{"token": c.Token}); err != nil {
		if ctx.Err() == nil {
			err = msg.E("Could not connect: {err}", "err", explain(err))
		}
		return errors.Join(err, os.Remove(fresh))
	}
	return os.Rename(fresh, filepath.Join(folder, file))
}

// prepare writes the state next to the one in use, and returns where.
func (e state) prepare(folder string) (string, error) {
	b, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	fresh := filepath.Join(folder, file+".new")
	if err := os.Remove(fresh); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	f, err := os.OpenFile(fresh, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	_, err = f.Write(b)
	return fresh, errors.Join(err, ownedBy(f, folder), f.Sync(), f.Close())
}

func (e state) save(folder string) error {
	fresh, err := e.prepare(folder)
	if err != nil {
		return err
	}
	return os.Rename(fresh, filepath.Join(folder, file))
}

// Send reads this host and sends the report. A problem renewing the identity does not stop it: it goes in notice.
func Send(ctx context.Context, folder, program string, accounts bool) (i *report.Report, notice error, err error) {
	if _, err := os.Stat(filepath.Join(folder, file)); errors.Is(err, os.ErrNotExist) {
		return nil, nil, ErrNotJoined
	}
	read := report.Read
	if accounts {
		read = report.ReadAccounts
	}
	if i, err = read(ctx, program); err != nil {
		return nil, nil, err
	}
	notice, err = Report(ctx, folder, i)
	return i, notice, err
}

// Report sends a report that was already read and, if it is time, renews the identity.
func Report(ctx context.Context, folder string, i *report.Report) (notice, err error) {
	b, err := os.ReadFile(filepath.Join(folder, file))
	if err != nil {
		return nil, err
	}
	var e state
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, msg.E("The file {file} is damaged: {err}", "file", file, "err", err)
	}
	current, change, err := e.try(ctx, i)
	if err != nil {
		return nil, err
	}
	if channel.IsFingerprint(current) && current != e.Server && current != e.NewServer {
		e.NewServer, change = current, true
	}
	if age := time.Since(e.From); e.Fresh == "" && (age > channel.IdentityLife || age < -24*time.Hour) {
		if e.Fresh, err = channel.NewIdentity(); err != nil {
			return err, nil
		}
		change = true
	}
	if change {
		// It must be saved before it is announced.
		if err := e.save(folder); err != nil {
			return msg.E("Could not save the identity: {err}", "err", err), nil
		}
	}
	if e.Fresh != "" {
		h, err := channel.FingerprintOf(e.Fresh)
		if err == nil {
			_, err = e.send(ctx, channel.RenewPath, map[string]string{"next": h})
		}
		if err != nil {
			return msg.E("Could not renew the identity, it will be tried again: {err}", "err", explain(err)), nil
		}
	}
	return nil, nil
}

// try sends the report with the new identities, if any, and if not accepted, with the previous ones. It keeps
// what worked.
func (e *state) try(ctx context.Context, i any) (current string, change bool, err error) {
	var errs []error
	for _, server := range []string{e.NewServer, e.Server} {
		for _, identity := range []string{e.Fresh, e.Identity} {
			if server == "" || identity == "" {
				continue
			}
			x := state{Addresses: e.Addresses, Server: server, Identity: identity}
			current, err := x.send(ctx, channel.ReportPath, i)
			if err == nil {
				if server == e.NewServer {
					e.Server, e.NewServer, change = server, "", true
				}
				if identity == e.Fresh {
					e.Identity, e.Fresh, e.From, change = identity, "", time.Now(), true
				}
				return current, change, nil
			}
			var r rejection
			if !errors.As(err, &r) {
				errs = append(errs, err)
				break // they never got to talk: another identity of ours would fail the same way
			}
			if r.code != http.StatusForbidden || identity == e.Identity {
				return "", false, err
			}
		}
	}
	return "", false, errors.Join(errs...)
}

// Run reports on start and then every six hours, until canceled.
func Run(ctx context.Context, folder, program string, accounts bool, notify func(msg.M)) error {
	failures := 0
	for {
		wait := every
		i, notice, err := Send(ctx, folder, program, accounts)
		var r rejection
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, ErrNotJoined):
			return err
		case errors.As(err, &r) && r.code < 500 && r.code != http.StatusTooManyRequests:
			notify(msg.T("The server rejected the report: {err}", "err", r.text)) // insisting right away does not fix it
		case err != nil:
			wait = min(time.Minute<<min(failures, 6), time.Hour)
			failures++
			notify(msg.T("Could not report: {err}", "err", explain(err)))
		default:
			failures = 0
			notify(Sent(i))
			if notice != nil {
				notify(msg.T("Notice: {text}", "text", explain(notice)))
			}
		}
		// Somewhat at random, so that they do not all report at once.
		wait += time.Duration(rand.Int64N(int64(wait / 5)))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

// Sent says how a report went.
func Sent(i *report.Report) msg.M {
	return msg.T("Report sent: {n} product.|Report sent: {n} products.", "n", len(i.Products))
}
