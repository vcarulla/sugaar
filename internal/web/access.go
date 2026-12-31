package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

// Cost of Argon2id: second option recommended by RFC 9106.
const (
	rounds  = 3
	threads = 4
)

var memory uint32 = 64 * 1024 // KiB; tests use less

const (
	maxDuration  = 12 * time.Hour
	idleDuration = 2 * time.Hour // unless the settings say otherwise
	freeFailures = 5
	maxWait      = 30 * time.Second // short: another program of this computer could fail on purpose
)

var userShape = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N}._@-]{1,63}$`)

func hashPassword(password string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	h := argon2.IDKey([]byte(password), salt, rounds, memory, threads, 32)
	return hex.EncodeToString(salt) + "$" + hex.EncodeToString(h)
}

func passwordMatches(password, saved string) bool {
	s, h, _ := strings.Cut(saved, "$")
	salt, err1 := hex.DecodeString(s)
	expected, err2 := hex.DecodeString(h)
	same := subtle.ConstantTimeCompare(argon2.IDKey([]byte(password), salt, rounds, memory, threads, 32), expected) == 1
	return same && err1 == nil && err2 == nil && len(expected) == 32
}

func acceptablePassword(user, password string) error {
	n := utf8.RuneCountInString(password)
	if n < 12 || len(password) > 512 {
		return msg.E("The password must have at least 12 characters.")
	}
	if strings.EqualFold(password, user) || strings.Count(password, password[:1]) == len(password) {
		return msg.E("That password is too easy to guess.")
	}
	return nil
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

type session struct {
	user, token     string
	start, lastUsed time.Time
}

// access handles signing in. Sessions live in memory: they end when the program closes.
type access struct {
	b        *vault.Vault
	cookie   string
	mu       sync.Mutex
	sessions map[[32]byte]*session
	code     string // to create the first user; empty if there is one
	failures int
	until    time.Time
	idle     time.Duration // without use, before signing out
	turn     chan struct{} // Argon2 uses a lot of memory: one at a time
	fake     string        // to take the same time if the user does not exist
	now      func() time.Time
}

func newAccess(ctx context.Context, b *vault.Vault, port int) (*access, error) {
	a := &access{b: b, cookie: fmt.Sprintf("sugaar_%d", port), sessions: map[[32]byte]*session{},
		turn: make(chan struct{}, 1), fake: hashPassword(random()), now: time.Now}
	var n int
	if err := b.QueryRowContext(ctx, "SELECT count(*) FROM user").Scan(&n); err != nil {
		return nil, err
	}
	if n == 0 {
		a.code = random()
	}
	return a, nil
}

func (a *access) pending() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.code
}

// throttle applies a growing wait after several failed attempts.
func (a *access) throttle() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if left := a.until.Sub(a.now()); left > 0 {
		return wait(msg.T("Too many attempts. Try again in {n} second.|Too many attempts. Try again in {n} seconds.", "n", int(left.Seconds())+1))
	}
	return nil
}

func (a *access) record(ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ok {
		a.failures = 0
		return
	}
	a.failures++
	if n := a.failures - freeFailures; n >= 0 {
		a.until = a.now().Add(min(time.Second<<min(n, 10), maxWait))
	}
}

func (a *access) check(ctx context.Context, user, password string) error {
	a.turn <- struct{}{}
	defer func() { <-a.turn }()
	if err := a.throttle(); err != nil {
		return err
	}
	saved := a.fake
	err := a.b.QueryRowContext(ctx, "SELECT password FROM user WHERE name=?", user).Scan(&saved)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	ok := len(password) <= 512 && passwordMatches(password, saved) && err == nil
	a.record(ok)
	if !ok {
		// The name typed may be a password entered in the wrong field: it is not saved.
		if err := vault.LogAction(ctx, a.b, "", msg.T("sign-in rejected"), msg.M{}); err != nil {
			return err
		}
		return denied(msg.T("The user or the password is not correct."))
	}
	return nil
}

func (a *access) createFirst(ctx context.Context, code, user, password string) error {
	a.turn <- struct{}{}
	defer func() { <-a.turn }()
	if err := a.throttle(); err != nil {
		return err
	}
	expected := a.pending()
	if expected == "" {
		return msg.E("There is already a user.")
	}
	if subtle.ConstantTimeCompare([]byte(code), []byte(expected)) != 1 {
		a.record(false)
		return denied(msg.T("The setup link is not valid. Use the one the program shows when it starts."))
	}
	if !userShape.MatchString(user) {
		return msg.E("The user name must have between 2 and 64 letters or numbers.")
	}
	if err := acceptablePassword(user, password); err != nil {
		return err
	}
	err := a.b.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO user(name, password, created) VALUES(?,?,?)", user, hashPassword(password), model.Today()); err != nil {
			return err
		}
		return vault.LogAction(ctx, tx, user, msg.T("user created"), msg.Text(user))
	})
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.code = ""
	a.mu.Unlock()
	return nil
}

func (a *access) changePassword(ctx context.Context, s *session, current, fresh string) error {
	if err := acceptablePassword(s.user, fresh); err != nil {
		return err
	}
	if err := a.check(ctx, s.user, current); err != nil {
		return err
	}
	err := a.b.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "UPDATE user SET password=? WHERE name=?", hashPassword(fresh), s.user); err != nil {
			return err
		}
		return vault.LogAction(ctx, tx, s.user, msg.T("password changed"), msg.M{})
	})
	if err != nil {
		return err
	}
	// This person's other sessions are closed.
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, x := range a.sessions {
		if x.user == s.user && x != s {
			delete(a.sessions, k)
		}
	}
	return nil
}

// open sets the cookie and returns the token, which the page sends with every request. Cookies do
// not tell ports apart: without the token, another program on this computer could use them.
func (a *access) open(w http.ResponseWriter, user string) string {
	id, token, now := random(), random(), a.now()
	a.mu.Lock()
	for k, s := range a.sessions {
		if a.expired(s, now) {
			delete(a.sessions, k)
		}
	}
	a.sessions[sha256.Sum256([]byte(id))] = &session{user, token, now, now}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: a.cookie, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return token
}

func (a *access) expired(s *session, now time.Time) bool {
	return now.Sub(s.start) > maxDuration || now.Sub(s.lastUsed) > a.idle
}

// who returns the session of a request, or nil. `active`: a person did it, not a poll.
func (a *access) who(r *http.Request, active bool) *session {
	c, err := r.Cookie(a.cookie)
	if err != nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	k, now := sha256.Sum256([]byte(c.Value)), a.now()
	s := a.sessions[k]
	if s == nil {
		return nil
	}
	if a.expired(s, now) {
		delete(a.sessions, k)
		return nil
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Sugaar")), []byte(s.token)) != 1 {
		return nil
	}
	if active {
		s.lastUsed = now
	}
	return s
}

func (a *access) close(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(a.cookie); err == nil {
		a.mu.Lock()
		delete(a.sessions, sha256.Sum256([]byte(c.Value)))
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: a.cookie, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}
