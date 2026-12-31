package main

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"

	"github.com/vcarulla/sugaar/internal/i18n"
	"github.com/vcarulla/sugaar/internal/msg"
)

// The program only has English for now. This one stands for any other that comes with it.
func init() {
	i18n.BuiltIn["pt"] = i18n.Language{Code: "pt", Name: "Português", Messages: map[string]i18n.Forms{}}
}

func TestLanguage(t *testing.T) {
	for locale, want := range map[string]string{
		"pt_BR.UTF-8": "pt", "pt": "pt", "PT-br": "pt", "pt_PT@euro": "pt", "pt-419": "pt", "pt-Latn-BR": "pt",
		"en_US.UTF-8": "en", "C": "en", "C.UTF-8": "en", "POSIX": "en", "xx_XX": "en", "": "en", "../pt": "en", "português": "en",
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
		{map[string]string{"SUGAAR_LANG": "pt", "LC_ALL": "en_US.UTF-8"}, "", "pt"},
		{map[string]string{"LC_ALL": "C", "LANG": "pt_BR.UTF-8"}, "pt-BR", "en"},
		{map[string]string{"LC_MESSAGES": "pt_BR", "LANG": "en_US"}, "", "pt"},
		{map[string]string{"LANG": "pt_BR.UTF-8"}, "en-US", "pt"},
		{nil, "pt-BR", "pt"},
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
		if s := inLanguage(c.err, look); s != c.want {
			t.Errorf("%q, expected %q", s, c.want)
		}
	}
}
