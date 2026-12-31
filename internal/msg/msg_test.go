package msg

import (
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
)

func TestFromOutside(t *testing.T) {
	var m M
	for _, sep := range []string{`"\u001b[31m"`, `"<b>"`, `""`} {
		if json.Unmarshal([]byte(`{"id":"{items}","args":{"items":["a","b"],"sep":`+sep+`}}`), &m) == nil {
			t.Error("accepted the separator", sep)
		}
	}
	if json.Unmarshal([]byte(`{"id":"{a}","args":{"a":{"id":"{b}{b}","args":{"b":"x"}}}}`), &m) == nil {
		t.Error("accepted a message that multiplies")
	}
	if !Repeats("{a}{a}") || !Repeats("x|{a} {b} {a}") || !Repeats("x|{a}|{a}") || Repeats("{n} row|{n} rows") {
		t.Error("repeated holes")
	}
}

func TestMessage(t *testing.T) {
	many := slices.Repeat([]M{T("x")}, 40)
	for _, x := range []struct {
		m    M
		want string
	}{
		{T("Hello"), "Hello"},
		{T("{n} row|{n} rows", "n", 1), "1 row"},
		{T("{n} row|{n} rows", "n", 0), "0 rows"},
		{T("{what}: {err}", "what", T("KEV"), "err", errors.New("boom")), "KEV: boom"},
		{T("In {list}", "list", []M{T("a"), Text("b")}), "In a, b"},
		{T("{missing} stays"), "{missing} stays"},
		{T("{a}", "a", "{b}", "b", "no"), "{b}"}, // data is not read as a template
		{Text("plain {n}"), "plain {n}"},
		{Text(`{"id":"trick"}`), `{"id":"trick"}`},
		{Join("; ", T("a"), T("b"), T("c")), "a; b; c"},
		{Join("; ", many...), strings.Repeat("x; ", 39) + "x"},
		{Join("; ", T("a"), Text(" b ")).Map(strings.TrimSpace), "a; b"},
	} {
		if s := x.m.String(); s != x.want {
			t.Errorf("%q, expected %q", s, x.want)
		}
		if s := Load(x.m.Store()).String(); s != x.want {
			t.Errorf("stored: %q, expected %q", s, x.want)
		}
		b, _ := json.Marshal(x.m)
		var y M
		if err := json.Unmarshal(b, &y); err != nil || y.String() != x.want {
			t.Errorf("sent: %q, expected %q: %v", y, x.want, err)
		}
	}
	es := func(id string, n float64, plural bool) string {
		if n == 1 {
			return "{n} fila"
		}
		return "{n} filas"
	}
	if s := T("{n} row|{n} rows", "n", 2).In(es); s != "2 filas" {
		t.Error(s)
	}
	err := E("Could not read: {err}", "err", fs.ErrNotExist)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Error("lost the cause")
	}
}
