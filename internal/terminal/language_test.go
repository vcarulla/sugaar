package terminal

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"

	"github.com/vcarulla/sugaar/internal/msg"
)

func TestLanguage(t *testing.T) {
	for locale, want := range map[string]string{
		"es_AR.UTF-8": "es", "es": "es", "ES-ar": "es", "es_ES@euro": "es", "es-419": "es", "es-Latn-AR": "es",
		"en_US.UTF-8": "en", "C": "en", "C.UTF-8": "en", "POSIX": "en", "xx_XX": "en", "": "en", "../es": "en", "español": "en",
	} {
		if s := builtIn(locale); s != want {
			t.Errorf("%q: %q, expected %q", locale, s, want)
		}
	}
	for _, c := range []struct {
		env    map[string]string
		system string
		want   string
	}{
		{map[string]string{"SUGAAR_LANG": "es", "LC_ALL": "en_US.UTF-8"}, "", "es"},
		{map[string]string{"LC_ALL": "C", "LANG": "es_AR.UTF-8"}, "es-AR", "en"},
		{map[string]string{"LC_MESSAGES": "es_AR", "LANG": "en_US"}, "", "es"},
		{map[string]string{"LANG": "es_AR.UTF-8"}, "en-US", "es"},
		{nil, "es-AR", "es"}, {nil, "eu-ES", "eu"},
		{nil, "", "en"},
	} {
		if s := detect(func(k string) string { return c.env[k] }, func() string { return c.system }); s != c.want {
			t.Errorf("%v: %q", c, s)
		}
	}
}

func TestErrorInLanguage(t *testing.T) {
	look := func(id string, _ float64, _ bool) string {
		return map[string]string{"Not {x}": "No {x}", "Bad": "Mal"}[id]
	}
	bad, no := msg.E("Bad"), msg.E("Not {x}", "x", "a")
	for _, c := range []struct {
		err  error
		want string
	}{
		{no, "No a"},
		{fmt.Errorf("file f: %w (g)", no), "file f: No a (g)"},
		{errors.Join(no, nil, bad, no), "No a\nMal\nNo a"},
		{fmt.Errorf("x %w y %w", bad, fmt.Errorf("[%w]", no)), "x Mal y [No a]"},
		{&fs.PathError{Op: "open", Path: "p", Err: bad}, "open p: Mal"},
		{errors.New("plain"), "plain"},
	} {
		if s := InLanguage(c.err, look); s != c.want {
			t.Errorf("%q, expected %q", s, c.want)
		}
	}
}
