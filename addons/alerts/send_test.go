package alerts

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"testing"
	"time"
)

const token = "123456789:AAEabcdefghijklmnopqrstuvwxyz012345"

func TestChecks(t *testing.T) {
	for _, x := range []Telegram{{"", "1"}, {"x", "1"}, {token + "/../x", "1"}, {token + "?a=b", "1"}, {token, ""}, {token, "a b"}, {token, "1; DROP"}, {token, "@a/b"}, {"1:" + strings.Repeat("a", 500), "1"}} {
		if x.Check() == nil {
			t.Error("accepted", x)
		}
	}
	for _, chat := range []string{"5", "-1001234567890", "@my_channel"} {
		if err := (&Telegram{" " + token + " ", chat}).Check(); err != nil {
			t.Error(chat, err)
		}
	}
	good := Email{"smtp.example.com", 587, "ana", "secret", "a@example.com", []string{"b@example.com", "b@example.com"}}
	if err := good.Check(); err != nil || len(good.To) != 1 {
		t.Fatal(err, good.To)
	}
	for name, change := range map[string]func(*Email){
		"server with port": func(e *Email) { e.Server = "a.com:25" }, "server with a line": func(e *Email) { e.Server = "a.com\r\nx" }, "empty server": func(e *Email) { e.Server = "" },
		"port 0": func(e *Email) { e.Port = 0 }, "port": func(e *Email) { e.Port = 70000 }, "account": func(e *Email) { e.Account = "a\r\nb" }, "password": func(e *Email) { e.Password = "a\r\nQUIT" },
		"password alone": func(e *Email) { e.Account = "" }, "from": func(e *Email) { e.From = "x" }, "from with name": func(e *Email) { e.From = "Ana <a@example.com>" },
		"from with header": func(e *Email) { e.From = "a@example.com\r\nBcc: z@example.com" }, "no recipients": func(e *Email) { e.To = nil },
		"two in one": func(e *Email) { e.To = []string{"a@b.com,c@d.com"} }, "too many": func(e *Email) { e.To = make([]string, 11) },
	} {
		e := good
		change(&e)
		if e.Check() == nil {
			t.Error("accepted:", name)
		}
	}
}

func TestTelegram(t *testing.T) {
	var got map[string]any
	answer, code := `{"ok":true,"result":{}}`, 200
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/bot"+token+"/") {
			t.Error(r.URL.Path)
		}
		got = nil
		json.NewDecoder(r.Body).Decode(&got)
		if code == 302 {
			w.Header().Set("Location", "/other")
		}
		w.WriteHeader(code)
		io.WriteString(w, answer)
	}))
	x := Sender{Base: s.URL}
	if err := x.Telegram(t.Context(), Telegram{token, "5"}, "Title", []string{"<b>one</b>", strings.Repeat("ñ", 9000)}); err != nil {
		t.Fatal(err)
	}
	if text := got["text"].(string); got["chat_id"] != "5" || !strings.HasPrefix(text, "Title\n<b>one</b>\n") || len([]rune(text)) > 4000 || got["parse_mode"] != nil {
		t.Error(got["chat_id"], len(text))
	}
	for _, y := range []struct {
		code         int
		answer, want string
	}{{401, `{"ok":false,"description":"Unauthorized"}`, "does not recognize"}, {400, `{"ok":false,"description":"Bad Request: chat not found ` + token + `"}`, "chat not found"},
		{200, `<html>`, "as expected"}, {302, `{}`, "answered"}, {500, ``, "as expected"}} {
		code, answer = y.code, y.answer
		err := x.Telegram(t.Context(), Telegram{token, "5"}, "a", nil)
		if err == nil || !strings.Contains(err.Error(), y.want) || strings.Contains(err.Error(), token) {
			t.Error(y.code, err)
		}
	}
	code, answer = 200, `{"ok":true,"result":[{"message":{"chat":{"id":7,"first_name":"Ana","last_name":"Paz"}}},{"message":{"chat":{"id":7,"first_name":"Ana"}}},{"my_chat_member":{"chat":{"id":-100,"title":"Team\u202e<b>"}}},{"x":1}]}`
	cs, err := x.Chats(t.Context(), token)
	if err != nil || fmt.Sprint(cs) != "[{-100 Team<b>} {7 Ana}]" {
		t.Error(cs, err)
	}
	s.Close()
	if err := x.Telegram(t.Context(), Telegram{token, "5"}, "a", nil); err == nil || strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Error("the token or the address leaked:", err)
	}
}

// mailServer is just enough of one. It keeps what it is told.
func mailServer(t *testing.T, starttls, accept bool) (port int, conf *tls.Config, said func() string) {
	web := httptest.NewUnstartedServer(nil)
	web.StartTLS() // only for its certificate, which is valid for example.com and 127.0.0.1
	cert, pool := web.TLS.Certificates[0], x509.NewCertPool()
	pool.AddCert(web.Certificate())
	web.Close()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	all := make(chan string, 1)
	go func() {
		n, err := l.Accept()
		if err != nil {
			return
		}
		defer n.Close()
		var log strings.Builder
		defer func() { all <- log.String() }()
		r, say := bufio.NewReader(n), func(s string) { io.WriteString(n, s+"\r\n") }
		say("220 hi")
		data, encrypted := false, false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			fmt.Fprint(&log, encrypted, " ", line)
			line = strings.TrimSpace(line)
			switch {
			case data:
				if line == "." {
					data = false
					say("250 ok")
				}
			case strings.HasPrefix(line, "EHLO") && starttls && !encrypted:
				say("250-x\r\n250 STARTTLS")
			case strings.HasPrefix(line, "EHLO"):
				say("250-x\r\n250 AUTH PLAIN")
			case line == "STARTTLS":
				say("220 go")
				c := tls.Server(n, &tls.Config{Certificates: []tls.Certificate{cert}})
				if c.Handshake() != nil {
					return
				}
				n, r, encrypted = c, bufio.NewReader(c), true
			case strings.HasPrefix(line, "AUTH") && !accept:
				say("535 no, " + "secret" + " is wrong")
			case strings.HasPrefix(line, "AUTH"):
				say("235 ok")
			case line == "DATA":
				data = true
				say("354 go")
			case line == "QUIT":
				say("221 bye")
				return
			default:
				say("250 ok")
			}
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, &tls.Config{RootCAs: pool}, func() string {
		select {
		case s := <-all:
			return s
		case <-time.After(5 * time.Second):
			return "nothing"
		}
	}
}

func TestEmail(t *testing.T) {
	e := func(port int) Email {
		return Email{"127.0.0.1", port, "ana", "secret", "a@example.com", []string{"b@example.com", "c@example.com"}}
	}
	port, conf, said := mailServer(t, true, true)
	if err := (Sender{TLS: conf}).Email(t.Context(), e(port), "3 fallas críticas\r\nBcc: z@example.com", []string{".", "Ñandú"}); err != nil {
		t.Fatal(err)
	}
	s := said()
	if strings.Contains(s, "false AUTH") || strings.Contains(s, "false MAIL") || strings.Count(s, "RCPT") != 2 {
		t.Error("something went without encryption:", s)
	}
	_, s, _ = strings.Cut(strings.ReplaceAll(s, "true ", ""), "DATA\r\n")
	m, err := mail.ReadMessage(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	if m.Header.Get("Bcc") != "" || m.Header.Get("Auto-Submitted") == "" {
		t.Error(m.Header)
	}
	b, _ := io.ReadAll(base64.NewDecoder(base64.StdEncoding, m.Body))
	if !strings.Contains(string(b), "Ñandú") {
		t.Errorf("%q", b)
	}

	port, conf, said = mailServer(t, true, false)
	if err := (Sender{TLS: conf}).Email(t.Context(), e(port), "a", nil); err == nil || !strings.Contains(err.Error(), "535") || strings.Contains(err.Error(), "secret") {
		t.Error(err)
	}
	if s := said(); strings.Contains(s, "MAIL") {
		t.Error(s)
	}
	// Without encryption, or with a certificate from someone else, nothing is sent.
	port, conf, _ = mailServer(t, false, true)
	if err := (Sender{TLS: conf}).Email(t.Context(), e(port), "a", nil); err == nil || !strings.Contains(err.Error(), "does not offer encryption") {
		t.Error(err)
	}
	port, _, said = mailServer(t, true, true)
	if err := (Sender{}).Email(t.Context(), e(port), "a", nil); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Error(err)
	}
	if s := said(); strings.Contains(s, "AUTH") {
		t.Error("the password went out:", s)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	l, _ := net.Listen("tcp4", "127.0.0.1:0") // accepts and says nothing
	defer l.Close()
	if err := (Sender{}).Email(ctx, e(l.Addr().(*net.TCPAddr).Port), "a", nil); err == nil {
		t.Error("it did not give up")
	}
}
