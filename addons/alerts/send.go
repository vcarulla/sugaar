package alerts

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/texts"
)

const (
	timeout       = 20 * time.Second
	maxTelegram   = 3500 // Telegram takes 4096 UTF-16 units
	maxAnswer     = 1 << 20
	MaxRecipients = 10
)

// Telegram is a bot and the chat it writes to.
type Telegram struct {
	Token string `json:"token"`
	Chat  string `json:"chat"`
}

// Email is a mail server and who writes to whom.
type Email struct {
	Server   string   `json:"server"`
	Port     int      `json:"port"`
	Account  string   `json:"account"` // empty if the server does not ask for it
	Password string   `json:"password"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

// Sender knows how to reach the services. It only sends: nothing it receives is obeyed. The zero value
// uses the real ones.
type Sender struct {
	Base string      // of Telegram, for tests
	TLS  *tls.Config // for tests
}

var (
	tokenShape  = regexp.MustCompile(`^[0-9]{5,20}:[A-Za-z0-9_-]{30,80}$`)
	chatShape   = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z][A-Za-z0-9_]{3,63})$`)
	serverShape = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,250}[A-Za-z0-9])?$`)
)

// CheckToken before using it: it becomes part of an address.
func CheckToken(token string) error {
	if !tokenShape.MatchString(token) {
		return msg.E("The bot token is not valid. BotFather gives it, and it looks like 123456789:AAE…")
	}
	return nil
}

func (t *Telegram) Check() error {
	t.Token, t.Chat = strings.TrimSpace(t.Token), strings.TrimSpace(t.Chat)
	if err := CheckToken(t.Token); err != nil {
		return err
	}
	if !chatShape.MatchString(t.Chat) {
		return msg.E("The chat is a number, or the name of a channel starting with @.")
	}
	return nil
}

func (e *Email) Check() error {
	e.Server, e.Account = strings.ToLower(strings.TrimSpace(e.Server)), strings.TrimSpace(e.Account)
	if !serverShape.MatchString(e.Server) {
		return msg.E("The mail server is not valid: use a name such as smtp.example.com, without a port.")
	}
	if e.Port < 1 || e.Port > 65535 {
		return msg.E("The port must be between {min} and {max}.", "min", "1", "max", "65535")
	}
	if texts.Clean(e.Account) != e.Account || utf8.RuneCountInString(e.Account) > 254 || len(e.Password) > 500 || strings.ContainsAny(e.Password, "\r\n\x00") {
		return msg.E("The mail account or its password is not valid.")
	}
	if e.Account == "" && e.Password != "" {
		return msg.E("Write the mail account the password belongs to.")
	}
	from, err := address(e.From)
	if err != nil {
		return err
	}
	e.From = from
	if len(e.To) == 0 || len(e.To) > MaxRecipients {
		return msg.E("Write between one and {max} recipients.", "max", MaxRecipients)
	}
	to := []string{}
	for _, x := range e.To {
		x, err := address(x)
		if err != nil {
			return err
		}
		if !slices.Contains(to, x) {
			to = append(to, x)
		}
	}
	e.To = to
	return nil
}

// address accepts only the bare address: a name could carry other headers.
func address(s string) (string, error) {
	s = strings.TrimSpace(s)
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || a.Name != "" || len(s) > 254 || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r >= 0x7f }) || strings.ContainsAny(s, `"<>,;:\`) {
		return "", msg.E("«{address}» is not a valid e-mail address.", "address", texts.Shorten(texts.Clean(s), 60))
	}
	return s, nil
}

// call asks Telegram for something. The token travels in the address, so no error may carry it.
func (s Sender) call(ctx context.Context, token, method string, body, result any) error {
	if err := CheckToken(token); err != nil {
		return err
	}
	base := s.Base
	if base == "" {
		base = "https://api.telegram.org"
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, "POST", base+"/bot"+token+"/"+method, bytes.NewReader(b))
	if err != nil {
		return msg.E("Telegram could not be reached.")
	}
	r.Header.Set("Content-Type", "application/json")
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	x, err := c.Do(r)
	if err != nil {
		return msg.E("Telegram could not be reached. Check the internet connection.")
	}
	defer x.Body.Close()
	var d struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
	}
	unexpected := msg.E("Telegram did not answer as expected (code {code}).", "code", strconv.Itoa(x.StatusCode))
	if json.NewDecoder(io.LimitReader(x.Body, maxAnswer)).Decode(&d) != nil {
		return unexpected
	}
	if !d.OK {
		if x.StatusCode == http.StatusUnauthorized || x.StatusCode == http.StatusNotFound {
			return msg.E("Telegram does not recognize that bot token.")
		}
		return msg.E("Telegram answered: {text}", "text", texts.Shorten(strings.ReplaceAll(texts.Clean(d.Description), token, "…"), 200))
	}
	if result != nil && json.Unmarshal(d.Result, result) != nil {
		return unexpected
	}
	return nil
}

// Telegram sends plain text: nothing in it can become a link or formatting.
func (s Sender) Telegram(ctx context.Context, t Telegram, title string, lines []string) error {
	text := strings.Join(slices.Concat([]string{title}, lines), "\n")
	return s.call(ctx, t.Token, "sendMessage", map[string]any{"chat_id": t.Chat, "text": texts.Shorten(text, maxTelegram),
		"link_preview_options": map[string]bool{"is_disabled": true}}, nil)
}

type Chat struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Chats that wrote to the bot lately, to choose one without having to find out its number.
func (s Sender) Chats(ctx context.Context, token string) ([]Chat, error) {
	type chat struct {
		ID       int64
		Title    string
		Username string
		First    string `json:"first_name"`
		Last     string `json:"last_name"`
	}
	type message struct{ Chat chat }
	var xs []struct {
		Message *message
		Member  *message `json:"my_chat_member"`
		Post    *message `json:"channel_post"`
	}
	if err := s.call(ctx, token, "getUpdates", map[string]any{"limit": 100, "timeout": 0}, &xs); err != nil {
		return nil, err
	}
	out := []Chat{}
	for _, x := range slices.Backward(xs) {
		for _, y := range []*message{x.Message, x.Member, x.Post} {
			if y == nil {
				continue
			}
			c := Chat{strconv.FormatInt(y.Chat.ID, 10), texts.Shorten(texts.Clean(y.Chat.Title+" "+y.Chat.First+" "+y.Chat.Last), 60)}
			if c.Name == "" {
				c.Name = texts.Shorten(texts.Clean(y.Chat.Username), 60)
			}
			if !slices.ContainsFunc(out, func(z Chat) bool { return z.ID == c.ID }) && len(out) < 20 {
				out = append(out, c)
			}
		}
	}
	return out, nil
}

// Email always goes encrypted: without TLS, neither the password nor the text is sent.
func (s Sender) Email(ctx context.Context, e Email, title string, lines []string) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conf := &tls.Config{}
	if s.TLS != nil {
		conf = s.TLS.Clone()
	}
	conf.ServerName, conf.MinVersion = e.Server, tls.VersionTLS12
	unreachable := msg.E("The mail server could not be reached at that address and port.")
	n, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(e.Server, strconv.Itoa(e.Port)))
	if err != nil {
		return unreachable
	}
	defer n.Close()
	if d, ok := ctx.Deadline(); ok {
		if err := n.SetDeadline(d); err != nil {
			return unreachable
		}
	}
	// 465 is encrypted from the start; the others, after asking for it.
	if e.Port == 465 {
		t := tls.Client(n, conf)
		if err := t.HandshakeContext(ctx); err != nil {
			return insecure(err)
		}
		n = t
	}
	c, err := smtp.NewClient(n, e.Server)
	if err != nil {
		return msg.E("The mail server did not answer as expected. Check the port.")
	}
	defer c.Close()
	if e.Port != 465 {
		if has, _ := c.Extension("STARTTLS"); !has {
			return msg.E("The mail server does not offer encryption on that port. Try 587 or 465.")
		}
		if err := c.StartTLS(conf); err != nil {
			return insecure(err)
		}
	}
	if e.Account != "" {
		if err := c.Auth(smtp.PlainAuth("", e.Account, e.Password, e.Server)); err != nil {
			return answered(msg.T("The mail server rejected the account or its password"), err, e.Password)
		}
	}
	refused := func(err error) error {
		return answered(msg.T("The mail server rejected the message"), err, e.Password)
	}
	if err := c.Mail(e.From); err != nil {
		return refused(err)
	}
	for _, x := range e.To {
		if err := c.Rcpt(x); err != nil {
			return refused(err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return refused(err)
	}
	if _, err := w.Write(envelope(e, title, lines, time.Now())); err != nil {
		return unreachable
	}
	if err := w.Close(); err != nil {
		return refused(err)
	}
	_ = c.Quit() // it has already been accepted
	return nil
}

func insecure(err error) error {
	var bad *tls.CertificateVerificationError
	if errors.As(err, &bad) {
		return msg.E("The certificate of the mail server is not valid for that name. Nothing was sent.")
	}
	return msg.E("An encrypted connection with the mail server could not be made. Check the port.")
}

// answered adds what the server said, without the password in case it repeats it.
func answered(what msg.M, err error, secret string) error {
	var p *textproto.Error
	if !errors.As(err, &p) {
		return msg.E("{what}.", "what", what)
	}
	text := texts.Clean(p.Msg)
	if secret != "" {
		text = strings.ReplaceAll(text, secret, "…")
	}
	return msg.E("{what}: {text}", "what", what, "text", strconv.Itoa(p.Code)+" "+texts.Shorten(text, 200))
}

// envelope writes the message. The text goes in base64, so no line of it can pass for a header.
func envelope(e Email, title string, lines []string, when time.Time) []byte {
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	_, domain, _ := strings.Cut(e.From, "@")
	var b bytes.Buffer
	for _, h := range [][2]string{{"From", "Sugaar <" + e.From + ">"}, {"To", strings.Join(e.To, ", ")}, {"Subject", mime.QEncoding.Encode("utf-8", texts.Clean(title))},
		{"Date", when.Format(time.RFC1123Z)}, {"Message-ID", "<" + hex.EncodeToString(id) + "@" + domain + ">"}, {"Auto-Submitted", "auto-generated"},
		{"MIME-Version", "1.0"}, {"Content-Type", "text/plain; charset=utf-8"}, {"Content-Transfer-Encoding", "base64"}} {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	b.WriteString("\r\n")
	body := base64.StdEncoding.EncodeToString([]byte(title + "\r\n\r\n" + strings.Join(lines, "\r\n") + "\r\n"))
	for len(body) > 76 {
		b.WriteString(body[:76] + "\r\n")
		body = body[76:]
	}
	b.WriteString(body + "\r\n")
	return b.Bytes()
}
