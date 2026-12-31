// Package msg holds the text people read. A message keeps its English text, which is also its
// identifier, apart from its data, so each person can read it in their own language, even long
// after it was stored.
//
//	msg.T("{n} row|{n} rows", "n", 3)
//
// The bar separates singular and plural, chosen by the argument "n".
package msg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// M is a message, or plain text that is never translated (names, addresses, technical errors).
type M struct {
	ID    string
	Args  map[string]any // text, whole numbers, decimals, true or false, M or []M
	Plain string         // only when ID is empty
	cause error
}

// T builds a message. The arguments are pairs of name and value.
func T(id string, pairs ...any) M {
	m := M{ID: id}
	for i := 0; i+1 < len(pairs); i += 2 {
		if m.Args == nil {
			m.Args = map[string]any{}
		}
		v := pairs[i+1]
		if e, ok := v.(error); ok {
			if m.cause == nil {
				m.cause = e
			}
			v = Of(e)
		}
		m.Args[pairs[i].(string)] = v
	}
	return m
}

// Text is something that is not translated.
func Text(s string) M { return M{Plain: s} }

// E is a message used as an error. An error among its arguments can still be found with errors.Is.
func E(id string, pairs ...any) error { m := T(id, pairs...); return &m }

func (m *M) Error() string { return m.String() }
func (m *M) Unwrap() error { return m.cause }

// Of turns an error into a message. Other people's errors stay as they are.
func Of(err error) M {
	if err == nil {
		return M{}
	}
	// Only when the message is the whole error: with something around it, the text would be lost.
	if m, ok := err.(*M); ok {
		return *m
	}
	return Text(err.Error())
}

// For tells whether an error was written for people, and gives its message.
func For(err error) (M, bool) {
	var m *M
	if errors.As(err, &m) {
		return *m, true
	}
	return M{}, false
}

func (m M) Empty() bool { return m.ID == "" && m.Plain == "" }

// String is the message in English.
func (m M) String() string { return m.In(nil) }

// Lookup gives the translation of an identifier for a number, or "" if there is none.
type Lookup func(id string, n float64, plural bool) string

var holes = regexp.MustCompile(`\{([a-z][a-z0-9_]*)\}`)

// Repeats tells whether a text uses the same hole twice. With messages inside messages, that multiplies
// the length at each level, so it is not accepted from outside.
func Repeats(s string) bool {
	one, many, _ := strings.Cut(s, "|") // the same way In does it
	for _, form := range []string{one, many} {
		hs := holes.FindAllString(form, -1)
		n := len(hs)
		if slices.Sort(hs); len(slices.Compact(hs)) != n {
			return true
		}
	}
	return false
}

// In writes the message with the translations of `look`. Without one, in English.
func (m M) In(look Lookup) string {
	if m.ID == "" {
		return m.Plain
	}
	one, many, plural := strings.Cut(m.ID, "|")
	n, counted := number(m.Args["n"])
	s := ""
	if look != nil {
		s = look(m.ID, n, plural && counted)
	}
	if s == "" {
		if s = one; plural && (!counted || n != 1) {
			s = many
		}
	}
	return holes.ReplaceAllStringFunc(s, func(h string) string {
		v, ok := m.Args[h[1:len(h)-1]]
		if !ok {
			return h
		}
		if xs, ok := v.([]M); ok {
			sep, ok := m.Args[separator].(string)
			if !ok {
				sep = ", "
			}
			ys := make([]string, len(xs))
			for i, x := range xs {
				ys[i] = x.In(look)
			}
			return strings.Join(ys, sep)
		}
		return write(v, look)
	})
}

func number(v any) (float64, bool) {
	switch v := v.(type) {
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case float64:
		return v, true
	}
	return 0, false
}

func write(v any, look Lookup) string {
	switch v := v.(type) {
	case M:
		return v.In(look)
	case []string:
		return strings.Join(v, ", ")
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

type wire struct {
	ID   string         `json:"id"`
	Args map[string]any `json:"args,omitempty"`
}

// MarshalJSON writes {"id", "args"}, or a plain string if it is not translated.
func (m M) MarshalJSON() ([]byte, error) {
	if m.ID == "" {
		return json.Marshal(m.Plain)
	}
	return json.Marshal(wire{m.ID, m.Args})
}

func (m *M) UnmarshalJSON(b []byte) error { return m.read(b, 0) }

const maxDepth = 4 // messages inside messages: more is not something Sugaar writes

func (m *M) read(b []byte, depth int) error {
	*m = M{}
	if b = bytes.TrimSpace(b); len(b) == 0 || b[0] != '{' {
		return json.Unmarshal(b, &m.Plain)
	}
	if depth > maxDepth {
		return errors.New("message nested too deep")
	}
	var w struct {
		ID   string
		Args map[string]json.RawMessage
	}
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	if Repeats(w.ID) {
		return errors.New("a message uses the same data twice")
	}
	m.ID = w.ID
	for k, raw := range w.Args {
		if m.Args == nil {
			m.Args = map[string]any{}
		}
		var err error
		switch raw = bytes.TrimSpace(raw); raw[0] {
		case '{':
			var x M
			err = x.read(raw, depth+1)
			m.Args[k] = x
		case '[':
			var rs []json.RawMessage
			err = json.Unmarshal(raw, &rs)
			xs := make([]M, len(rs))
			for i := range rs {
				err = errors.Join(err, xs[i].read(rs[i], depth+1))
			}
			m.Args[k] = xs
		default:
			var v any
			err = json.Unmarshal(raw, &v)
			if s, _ := v.(string); err == nil && k == separator && !slices.Contains(separators, s) {
				err = errors.New("unknown separator")
			}
			m.Args[k] = v
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Store writes the message for a text column of the database.
func (m M) Store() string {
	if m.ID == "" && !strings.HasPrefix(m.Plain, "{") {
		return m.Plain
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// Load reads what Store wrote.
func Load(s string) M {
	var m M
	if strings.HasPrefix(s, "{") || strings.HasPrefix(s, `"{`) {
		if json.Unmarshal([]byte(s), &m) == nil {
			return m
		}
	}
	return Text(s)
}

// Map applies f to every text inside, to clean or shorten what comes from outside.
func (m M) Map(f func(string) string) M {
	x := M{ID: f(m.ID), Plain: f(m.Plain), cause: m.cause}
	for k, v := range m.Args {
		if x.Args == nil {
			x.Args = map[string]any{}
		}
		switch v := v.(type) {
		case string:
			if k != separator { // its spaces matter
				v = f(v)
			}
			x.Args[k] = v
		case M:
			x.Args[k] = v.Map(f)
		case []M:
			ys := make([]M, len(v))
			for i := range v {
				ys[i] = v[i].Map(f)
			}
			x.Args[k] = ys
		case []string:
			ys := make([]string, len(v))
			for i := range v {
				ys[i] = f(v[i])
			}
			x.Args[k] = ys
		default:
			x.Args[k] = v
		}
	}
	return x
}

// separator is the argument with what goes between the messages of a list. Without it, a comma.
const separator = "sep"

// separators are the only ones accepted from outside: nothing cleans or measures them.
var separators = []string{" ", ", ", "; ", ": ", ". "}

// Join puts messages one after another with something in between, such as ". " or "; ".
func Join(sep string, ms ...M) M {
	switch len(ms) {
	case 0:
		return M{}
	case 1:
		return ms[0]
	}
	// {items} has nothing to translate, so it is not in the language files.
	return M{ID: "{items}", Args: map[string]any{"items": ms, separator: sep}}
}
