// Package terminal is how the programs of Sugaar talk to whoever is at a terminal: in their language.
package terminal

import (
	"errors"
	"os"
	"regexp"
	"strings"

	"github.com/vcarulla/sugaar/internal/i18n"
	"github.com/vcarulla/sugaar/internal/msg"
)

// Chosen is the language in which the terminal is written.
func Chosen() string {
	if language != "" {
		return builtIn(language)
	}
	return detect(os.Getenv, systemLanguage)
}

// detect gives the language of the session: the first setting that says something decides.
func detect(env func(string) string, system func() string) string {
	for _, k := range []string{"SUGAAR_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := env(k); v != "" {
			return builtIn(v)
		}
	}
	return builtIn(system())
}

var localeShape = regexp.MustCompile(`^([A-Za-z]{2,3})(?:[_-]([A-Za-z]{4}))?(?:[_-]([A-Za-z]{2}|[0-9]{3}))?(?:[.@].*)?$`)

// builtIn turns a setting such as es_AR.UTF-8 into the code of a language this program has, or English.
func builtIn(locale string) string {
	m := localeShape.FindStringSubmatch(strings.TrimSpace(locale))
	if m == nil { // "C" and "POSIX" too
		return i18n.Default
	}
	base, region := strings.ToLower(m[1]), strings.ToUpper(m[3])
	script := ""
	if m[2] != "" {
		script = "-" + strings.ToUpper(m[2][:1]) + strings.ToLower(m[2][1:])
	}
	for _, code := range []string{base + script + "-" + region, base + script, base + "-" + region, base} {
		if _, has := i18n.BuiltIn[code]; has {
			return code
		}
	}
	return i18n.Default
}

// InLanguage writes an error. Each message inside is translated and the text around it stays.
func InLanguage(err error, look msg.Lookup) string {
	if m, ok := err.(*msg.M); ok {
		return m.In(look)
	}
	inside := []error{errors.Unwrap(err)}
	if many, ok := err.(interface{ Unwrap() []error }); ok {
		inside = many.Unwrap()
	}
	s, out := err.Error(), ""
	for _, e := range inside {
		if e == nil || e.Error() == "" {
			continue
		}
		// In order, so that one already translated is not searched again.
		if before, after, ok := strings.Cut(s, e.Error()); ok {
			out, s = out+before+InLanguage(e, look), after
		}
	}
	return out + s
}
