// Package alerts is an add-on: it tells by Telegram or e-mail what is new, while Sugaar is open. Each thing is
// told once. What was already there when it is set up is not told, only counted as known.
package alerts

import (
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/i18n"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/texts"
	"github.com/vcarulla/sugaar/internal/web"
)

//go:embed page.js
var page []byte

var sender Sender // the tests use another

func init() { web.Register(func() web.Addon { return &alerts{sender: sender, opened: time.Now()} }) }

type alerts struct {
	sender Sender
	opened time.Time
	looked string // what the last look saw
}

type settings struct {
	Telegram *Telegram `json:"telegram,omitempty"`
	Email    *Email    `json:"email,omitempty"`
	Level    int       `json:"level"`    // up to which priority
	Hosts    bool      `json:"hosts"`    // hosts that stop reporting, or report something odd
	Lists    bool      `json:"lists"`    // public lists that are halted or keep failing
	Detail   bool      `json:"detail"`   // names, and not only how many
	Language string    `json:"language"` // of the messages
	Known    string    `json:"known"`    // since when what was already there is noted; empty if not yet
}

func (c *settings) has(channel string) bool {
	return channel == "telegram" && c.Telegram != nil || channel == "email" && c.Email != nil
}

func (c *settings) channels() []string {
	return slices.DeleteFunc([]string{"telegram", "email"}, func(x string) bool { return !c.has(x) })
}

// queue is what is still to be delivered in a channel, and how it is going.
type queue struct {
	Messages []message `json:"messages"`
	Tries    int       `json:"tries"`
	Next     time.Time `json:"next"`
	Last     string    `json:"last"` // last one delivered
	Error    *msg.M    `json:"error,omitempty"`
	Lost     int       `json:"lost"` // the ones given up on
}

type message struct {
	Time  time.Time `json:"time"`
	Title msg.M     `json:"title"`
	Lines []msg.M   `json:"lines"`
}

const (
	silentAfter  = 24 * time.Hour // at least, and four reports in a row
	openFor      = 9 * time.Hour  // at least, and a report and a half: before that, it may just not have found Sugaar open
	failingAfter = 24 * time.Hour
	keepUnsent   = 48 * time.Hour
	keepGone     = 7 * 24 * time.Hour // a vulnerability that comes back before this is not news
	maxQueue     = 20
	maxLines     = 10
	seen         = "seen|"
)

func (*alerts) About() (string, msg.M, msg.M) {
	return "alerts", msg.T("Alerts"), msg.T("Tells you by Telegram or e-mail when something new appears.")
}

func (*alerts) Page() []byte { return page }

func read(k *web.Keep) (settings, map[string]*queue, error) {
	c, q := settings{Level: 2, Hosts: true, Lists: true, Language: i18n.Default}, map[string]*queue{}
	if err := k.Get("settings", &c); err != nil {
		return c, q, err
	}
	err := k.Get("queue", &q)
	for _, x := range c.channels() {
		if q[x] == nil {
			q[x] = &queue{}
		}
	}
	return c, q, err
}

func load(ctx context.Context, h *web.AddonHost) (c settings, q map[string]*queue, err error) {
	err = h.Tx(ctx, func(k *web.Keep) (err error) { c, q, err = read(k); return err })
	return c, q, err
}

// State never carries the token or the password.
func (*alerts) State(k *web.Keep) (any, error) {
	c, q, err := read(k)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"level": c.Level, "hosts": c.Hosts, "lists": c.Lists, "detail": c.Detail, "language": c.Language}
	how := func(x string, more map[string]any) {
		more["last"], more["error"], more["waiting"], more["lost"] = q[x].Last, q[x].Error, len(q[x].Messages), q[x].Lost
		out[x] = more
	}
	if t := c.Telegram; t != nil {
		how("telegram", map[string]any{"chat": t.Chat})
	}
	if e := c.Email; e != nil {
		how("email", map[string]any{"server": e.Server, "port": e.Port, "account": e.Account, "from": e.From, "to": e.To})
	}
	return out, nil
}

var (
	errRequest  = msg.E("The request is not valid.")
	errLanguage = msg.E("That language is not here.")
)

func (a *alerts) Do(h *web.AddonHost, action string, r *http.Request) (any, error) {
	ctx := r.Context()
	c, q, err := load(ctx, h)
	if err != nil {
		return nil, err
	}
	var what, detail msg.M
	var language string // of whoever turns a channel on
	isFirst := len(c.channels()) == 0
	switch action {
	case "chats":
		p, err := web.ReadBody[struct{ Token string }](r)
		if err != nil {
			return nil, err
		}
		if p.Token = strings.TrimSpace(p.Token); p.Token == "" && c.Telegram != nil {
			p.Token = c.Telegram.Token
		}
		xs, err := a.sender.Chats(ctx, p.Token)
		return map[string]any{"chats": xs}, err
	case "telegram":
		p, err := web.ReadBody[struct{ Token, Chat, Language string }](r)
		if err != nil {
			return nil, err
		}
		t := Telegram{strings.TrimSpace(p.Token), p.Chat}
		if t.Token == "" && c.Telegram != nil {
			t.Token = c.Telegram.Token
		}
		if err := t.Check(); err != nil {
			return nil, err
		}
		c.Telegram, language, detail = &t, p.Language, msg.Text("Telegram")
	case "email":
		p, err := web.ReadBody[struct {
			Email
			Language string
		}](r)
		if err != nil {
			return nil, err
		}
		e := p.Email
		// The saved password only goes to the server and account it was written for.
		if old := c.Email; old != nil && e.Password == "" && strings.EqualFold(strings.TrimSpace(e.Server), old.Server) && e.Port == old.Port && strings.TrimSpace(e.Account) == old.Account {
			e.Password = old.Password
		}
		if err := e.Check(); err != nil {
			return nil, err
		}
		if e.Account != "" && e.Password == "" {
			return nil, msg.E("Write the password of the mail account.")
		}
		c.Email, language, detail = &e, p.Language, msg.T("E-mail")
	case "off":
		p, err := web.ReadBody[struct{ Channel string }](r)
		if err != nil {
			return nil, err
		}
		if !c.has(p.Channel) {
			return nil, errRequest
		}
		delete(q, p.Channel)
		what = msg.T("alerts: turned off")
		if p.Channel == "telegram" {
			c.Telegram, detail = nil, msg.Text("Telegram")
		} else {
			c.Email, detail = nil, msg.T("E-mail")
		}
	case "options":
		p, err := web.ReadBody[struct {
			Level                int
			Hosts, Lists, Detail bool
			Language             string
		}](r)
		if err != nil {
			return nil, err
		}
		if p.Level < 1 || p.Level > 3 {
			return nil, errRequest
		}
		if _, has := h.Lookup(ctx, p.Language); !has {
			return nil, errLanguage
		}
		if p.Level != c.Level || p.Hosts != c.Hosts || p.Lists != c.Lists {
			c.Known = "" // what counts from now on and was already there is not news
		}
		c.Level, c.Hosts, c.Lists, c.Detail, c.Language = p.Level, p.Hosts, p.Lists, p.Detail, p.Language
		what, detail = msg.T("alerts: changed what is told"), msg.T("up to P{level}", "level", strconv.Itoa(c.Level))
	default:
		return nil, msg.E("Unknown action.")
	}
	if action == "telegram" || action == "email" {
		if isFirst { // from here on it is told, in the language of whoever sets it up
			if _, has := h.Lookup(ctx, language); !has {
				return nil, errLanguage
			}
			c.Language, c.Known = language, ""
		}
		// A channel is only saved if a message gets there.
		if err := a.send(ctx, h, &c, action, message{Title: msg.T("Sugaar: test message"), Lines: []msg.M{msg.T("Alerts will arrive here while Sugaar is open.")}}); err != nil {
			return nil, err
		}
		what = msg.T("alerts: turned on")
		q[action] = &queue{Last: time.Now().Format(time.RFC3339)}
	}
	a.looked = ""
	return nil, h.Tx(ctx, func(k *web.Keep) error {
		if err := k.Set("settings", c); err != nil {
			return err
		}
		if err := k.Set("queue", q); err != nil {
			return err
		}
		return k.Log(what, detail)
	})
}

func (a *alerts) send(ctx context.Context, h *web.AddonHost, c *settings, channel string, m message) error {
	look, _ := h.Lookup(ctx, c.Language) // if it is no longer here, English
	lines := []string{}
	for _, l := range m.Lines {
		lines = append(lines, texts.Clean(l.In(look))) // a name cannot start a line of its own
	}
	if channel == "telegram" {
		return a.sender.Telegram(ctx, *c.Telegram, m.Title.In(look), lines)
	}
	return a.sender.Email(ctx, *c.Email, m.Title.In(look), lines)
}

// item is something to tell.
type item struct {
	priority  int // of a vulnerability; 0 is something else
	cve       string
	product   string
	host      string
	line, dry msg.M // with names and without them
	unsure    bool  // too soon to tell it, but if it was already told, it is still there
}

func (a *alerts) Turn(ctx context.Context, h *web.AddonHost, now time.Time) error {
	c, q, err := load(ctx, h)
	if err != nil || len(c.channels()) == 0 {
		return err
	}
	v, err := h.Look(ctx)
	if err != nil {
		return err
	}
	if v.Ready {
		if err := a.note(ctx, h, &c, q, v, now); err != nil {
			return err
		}
	}
	return a.deliver(ctx, h, &c, q, now)
}

// note finds what had not been told and leaves it in the queues.
func (a *alerts) note(ctx context.Context, h *web.AddonHost, c *settings, q map[string]*queue, v *web.View, now time.Time) error {
	items := others(c, v, now, now.Sub(a.opened))
	sure := slices.DeleteFunc(slices.Sorted(maps.Keys(items)), func(k string) bool { return items[k].unsure })
	looked := fmt.Sprint(v.Stamp, c.Level, c.Known, now.Format(time.DateOnly), sure, slices.Sorted(maps.Keys(items)))
	if looked == a.looked {
		return nil
	}
	decided := map[string]bool{}
	for i := range v.Findings {
		f := &v.Findings[i]
		if f.Priority > c.Level {
			break // they come by priority
		}
		k := "cve|" + f.CVE + "|" + f.Component + "|" + f.Product
		if f.Decision != "" {
			decided[k] = true
		} else if _, has := items[k]; !has {
			items[k] = item{priority: f.Priority, cve: f.CVE, product: cmp.Or(v.Names[f.Product], f.Product), host: f.Component}
		}
	}
	err := h.Tx(ctx, func(k *web.Keep) error {
		fresh, err := remember(k, items, decided, now)
		if err != nil {
			return err
		}
		if c.Known == "" {
			c.Known = now.Format(time.RFC3339)
			return k.Set("settings", c)
		}
		if len(fresh) == 0 {
			return nil
		}
		m := compose(fresh, c.Detail, now)
		for _, x := range c.channels() {
			q[x].Messages = append(q[x].Messages, m)
			if n := len(q[x].Messages) - maxQueue; n > 0 {
				q[x].Messages, q[x].Lost = q[x].Messages[n:], q[x].Lost+n
			}
		}
		return k.Set("queue", q)
	})
	if err == nil {
		a.looked = looked
	}
	return err
}

// remember updates the marks and gives what had none, or was less urgent.
func remember(k *web.Keep, items map[string]item, decided map[string]bool, now time.Time) ([]item, error) {
	raw, err := k.All(seen)
	if err != nil {
		return nil, err
	}
	old := map[string]mark{}
	for key, s := range raw {
		var m mark
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			return nil, err
		}
		old[strings.TrimPrefix(key, seen)] = m
	}
	fresh := []item{}
	for key, x := range items {
		was, has := old[key]
		if has && was.Priority == x.priority && was.Gone == 0 || !has && x.unsure {
			continue
		}
		if !has || x.priority < was.Priority { // it may also have become more urgent
			fresh = append(fresh, x)
		}
		if err := k.Set(seen+key, mark{Priority: x.priority}); err != nil {
			return nil, err
		}
	}
	for key, was := range old {
		if _, has := items[key]; has {
			continue
		}
		var err error
		switch {
		case was.Priority == 0 || decided[key] || was.Gone > 0 && now.Sub(time.Unix(was.Gone, 0)) > keepGone:
			err = k.Delete(seen + key)
		case was.Gone == 0:
			was.Gone = now.Unix()
			err = k.Set(seen+key, was)
		}
		if err != nil {
			return nil, err
		}
	}
	return fresh, nil
}

// mark of something already told. Gone is when it stopped being there.
type mark struct {
	Priority int   `json:"p"`
	Gone     int64 `json:"g,omitempty"`
}

func others(c *settings, v *web.View, now time.Time, open time.Duration) map[string]item {
	out := map[string]item{}
	if c.Hosts {
		for _, x := range v.Reports {
			if now.Sub(x.Seen) > max(silentAfter, 4*x.Every) {
				out["silent|"+x.Host] = item{unsure: open < max(openFor, x.Every*3/2), line: msg.T("{host} has not reported for more than a day.", "host", x.Host), dry: msg.T("A host has not reported for more than a day.")}
			}
		}
		for _, x := range v.Odd {
			out["odd|"+x.Kind+"|"+x.Host] = item{line: msg.T("To review in {host}: {what}.", "host", x.Host, "what", x.What), dry: msg.T("There is something to review in what a host reports.")}
		}
	}
	if c.Lists {
		for _, x := range v.Lists {
			if x.Halted {
				m := msg.T("A public list changed abruptly and was not accepted: review it in Sources.")
				out["halted|"+x.Source] = item{line: m, dry: m}
			} else if !x.Since.IsZero() && now.Sub(x.Since) > failingAfter {
				m := msg.T("A public list has not been updated for more than a day: see it in Sources.")
				out["failing|"+x.Source] = item{line: m, dry: m}
			}
		}
	}
	return out
}

// compose puts everything found in one look in a single message.
func compose(xs []item, detail bool, now time.Time) message {
	type group struct {
		item
		hosts map[string]bool
	}
	groups, cves, rest := map[string]*group{}, map[string]int{}, map[string]msg.M{}
	for _, x := range xs {
		if x.priority == 0 {
			l := x.dry
			if detail {
				l = x.line
			}
			rest[l.String()] = l
			continue
		}
		if p, has := cves[x.cve]; !has || x.priority < p {
			cves[x.cve] = x.priority
		}
		k := x.cve + "|" + x.product
		g := groups[k]
		if g == nil {
			g = &group{x, map[string]bool{}}
			groups[k] = g
		}
		g.priority = min(g.priority, x.priority)
		g.hosts[x.host] = true
	}
	m := message{Time: now, Title: msg.T("Sugaar: something to review")}
	if len(cves) > 0 {
		m.Title = msg.T("Sugaar: {n} vulnerability, new or more urgent|Sugaar: {n} vulnerabilities, new or more urgent", "n", len(cves))
		by := [4]int{}
		for _, p := range cves {
			by[p]++
		}
		for p, n := range by {
			if n > 0 {
				m.Lines = append(m.Lines, msg.Text(fmt.Sprintf("P%d: %d", p, n)))
			}
		}
	}
	andMore := func(n int) {
		if n > maxLines {
			m.Lines = append(m.Lines, msg.T("And {n} more.", "n", n-maxLines))
		}
	}
	if detail {
		sorted := slices.SortedFunc(maps.Values(groups), func(a, b *group) int {
			return cmp.Or(a.priority-b.priority, strings.Compare(a.cve+a.product, b.cve+b.product))
		})
		for _, g := range sorted[:min(len(sorted), maxLines)] {
			where := msg.Text(g.host)
			if len(g.hosts) > 1 {
				where = msg.T("{n} host|{n} hosts", "n", len(g.hosts))
			}
			m.Lines = append(m.Lines, msg.T("P{priority} {cve}: {product} on {host}", "priority", strconv.Itoa(g.priority), "cve", g.cve, "product", g.product, "host", where))
		}
		andMore(len(sorted))
	}
	for _, s := range slices.Sorted(maps.Keys(rest))[:min(len(rest), maxLines)] {
		m.Lines = append(m.Lines, rest[s])
	}
	andMore(len(rest))
	m.Lines = append(m.Lines, msg.T("Open Sugaar to see everything."))
	return m
}

// deliver what is waiting. If it does not get there, it is tried again later and later, for two days.
func (a *alerts) deliver(ctx context.Context, h *web.AddonHost, c *settings, q map[string]*queue, now time.Time) error {
	save := func() error {
		return h.Tx(ctx, func(k *web.Keep) error { return k.Set("queue", q) })
	}
	for _, channel := range c.channels() {
		x, changed := q[channel], false
		for len(x.Messages) > 0 && now.Sub(x.Messages[0].Time) > keepUnsent {
			x.Messages, x.Lost, changed = x.Messages[1:], x.Lost+1, true
		}
		for len(x.Messages) > 0 && !now.Before(x.Next) {
			err := a.send(ctx, h, c, channel, x.Messages[0])
			if ctx.Err() != nil {
				return ctx.Err() // closing: it stays for next time
			}
			if err != nil {
				m := msg.Of(err)
				x.Error, x.Next = &m, now.Add(min(time.Minute<<min(x.Tries, 6), time.Hour))
				x.Tries++
			} else {
				x.Messages, x.Error, x.Tries, x.Next = x.Messages[1:], nil, 0, time.Time{}
				x.Last = now.Format(time.RFC3339)
			}
			// Saved after each one, so as not to repeat it if Sugaar closes.
			if err := save(); err != nil {
				return err
			}
			changed = false
		}
		if changed {
			if err := save(); err != nil {
				return err
			}
		}
	}
	return nil
}
