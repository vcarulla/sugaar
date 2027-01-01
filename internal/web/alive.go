package web

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/vcarulla/sugaar/internal/vault"
)

// Another user of the computer could take the port and show a false page that asks for the password. So the
// running Sugaar proves that it can read a private file of the data folder, without ever sending it.

func aliveFile(dir string, port int) string {
	return filepath.Join(dir, "running-"+strconv.Itoa(port)+".key")
}

// proof includes the port: otherwise the answer of a Sugaar in another port could be passed on.
func proof(secret []byte, port int, nonce string) []byte {
	h := hmac.New(sha256.New, secret)
	h.Write([]byte("sugaar alive\n" + strconv.Itoa(port) + "\n" + nonce))
	return h.Sum(nil)
}

// Recognizable lets Alive recognize this server until remove is called. It goes before Serve.
func (s *Server) Recognizable(dir string) (remove func(), err error) {
	path := aliveFile(dir, s.port)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret) // it never fails
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	f, err := vault.CreatePrivate(path)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(secret)
	if closed := f.Close(); err == nil {
		err = closed
	}
	if err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	s.secret = secret
	return func() { _ = os.Remove(path) }, nil
}

func (s *Server) alive(w http.ResponseWriter, r *http.Request) {
	nonce := r.URL.Query().Get("nonce")
	if b, err := hex.DecodeString(nonce); err != nil || len(b) != 32 || s.secret == nil {
		fail(w, errInvalid)
		return
	}
	respond(w, http.StatusOK, map[string]string{"proof": hex.EncodeToString(proof(s.secret, s.port, nonce))})
}

// Alive says whether the one at that port is the Sugaar that uses this data folder.
func Alive(ctx context.Context, dir string, port int) bool {
	secret, err := os.ReadFile(aliveFile(dir, port))
	if err != nil || len(secret) != 32 {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	nonce := hex.EncodeToString(b)
	r, err := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:"+strconv.Itoa(port)+"/api/alive?nonce="+nonce, nil)
	if err != nil {
		return false
	}
	// Without the proxy of the system, and without following it elsewhere.
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	x, err := c.Do(r)
	if err != nil {
		return false
	}
	defer x.Body.Close()
	var answer struct{ Proof string }
	if json.NewDecoder(io.LimitReader(x.Body, 1024)).Decode(&answer) != nil {
		return false
	}
	got, err := hex.DecodeString(answer.Proof)
	return err == nil && hmac.Equal(got, proof(secret, port, nonce))
}
