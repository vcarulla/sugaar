package texts

import (
	"strings"
	"testing"

	"github.com/vcarulla/sugaar/internal/msg"
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"  a \n\t b  ":            "a b",
		"a\x00b\x1b[31mc":         "a b [31mc", // without the escape it cannot color any terminal
		"factura\u202egnp.exe":    "facturagnp.exe",
		"serv\u200bidor\ufeff":    "servidor",
		"a\U000e0041b":            "ab", // invisible tags
		"👩\u200d💻 año ñandú 日本":   "👩\u200d💻 año ñandú 日本",
		"'; DROP TABLE x; -- <b>": "'; DROP TABLE x; -- <b>", // left alone: it is stored and shown as text
	} {
		if x := Clean(in); x != want {
			t.Errorf("%q: %q", in, x)
		}
	}
	x := msg.Text("x")
	if Measure(x, strings.Repeat("ñ", 10), 10) != nil || Measure(x, strings.Repeat("ñ", 11), 10) == nil {
		t.Error("it counts bytes instead of characters")
	}
}

func TestFirst(t *testing.T) {
	if First("ñandú", 3) != "ñan" || First("ñandú", 5) != "ñandú" || Shorten("ñandú", 3) != "ñan…" || Shorten("ñandú", 5) != "ñandú" {
		t.Error("it cuts in the wrong place")
	}
}
