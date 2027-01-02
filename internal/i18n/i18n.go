// Package i18n reads the language files, the built-in ones and those each installation adds.
//
// A file has a code, a name, the version of Sugaar whose texts it was made with and the messages: for each English text,
// its translation. If the text
// changes with a number, the translation is an object with the plural forms of that language
// (zero, one, two, few, many, other), as in Unicode CLDR. What is missing is shown in English.
package i18n

import (
	"embed"
	"encoding/json"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/texts"
	"github.com/vcarulla/sugaar/internal/version"
)

//go:embed locales
var locales embed.FS

// Default is the language of the program itself.
const Default = "en"

const (
	MaxFile   = 2 << 20
	MaxCustom = 50 // languages added to one installation
	maxText   = 4000
	maxShown  = 5 // problems listed when a file is rejected
)

// Forms are the plural forms of a translation. With no plural, only "other".
type Forms map[string]string

func (f Forms) MarshalJSON() ([]byte, error) {
	if s, ok := f["other"]; ok && len(f) == 1 {
		return json.Marshal(s)
	}
	return json.Marshal(map[string]string(f))
}

func (f *Forms) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var s string
		err := json.Unmarshal(b, &s)
		*f = Forms{"other": s}
		return err
	}
	var m map[string]string
	err := json.Unmarshal(b, &m)
	*f = m
	return err
}

type Language struct {
	Code     string           `json:"code"`              // "fr", "pt-BR"
	Name     string           `json:"name"`              // in that language: "Português"
	Version  string           `json:"version,omitempty"` // of Sugaar, whose texts it was made with; empty if it does not say
	Messages map[string]Forms `json:"messages"`
}

// english is the list of all the texts, with the version of Sugaar they belong to.
type english struct {
	Code    string   `json:"code"`
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Texts   []string `json:"texts"`
}

var source = func() (e english) {
	b, err := locales.ReadFile("locales/en.json")
	if err != nil {
		panic(err)
	}
	if err := json.Unmarshal(b, &e); err != nil {
		panic("language list: " + err.Error())
	}
	return e
}()

// IDs are all the texts of the program, in English.
var IDs = source.Texts

// BuiltIn languages come with the program, by code. English has no messages: it is the text itself. The page only
// offers the others once someone adds them to the installation.
var BuiltIn = func() map[string]Language {
	m := map[string]Language{Default: {Code: Default, Name: source.Name, Version: source.Version, Messages: map[string]Forms{}}}
	fs, err := locales.ReadDir("locales")
	if err != nil {
		panic(err)
	}
	for _, f := range fs {
		if f.Name() == "en.json" {
			continue
		}
		b, err := locales.ReadFile(path.Join("locales", f.Name()))
		if err != nil {
			panic(err)
		}
		l, _, err := Read(b)
		if err != nil {
			panic(f.Name() + ": " + err.Error())
		}
		m[l.Code] = l
	}
	return m
}()

var (
	codeShape = regexp.MustCompile(`^[a-z]{2,3}(-[A-Z][a-z]{3})?(-([A-Z]{2}|[0-9]{3}))?$`)
	hole      = regexp.MustCompile(`\{[a-z][a-z0-9_]*\}`)
	tag       = regexp.MustCompile(`<[^>]*>`)
	allForms  = []string{"zero", "one", "two", "few", "many", "other"}
)

// Read checks a language file. It also says how many texts are not from this version of Sugaar: they
// are left out, so that a file made for another version still works.
func Read(raw []byte) (Language, int, error) {
	var l Language
	if len(raw) > MaxFile {
		return l, 0, msg.E("The file is too large: the limit is {mb} MB.", "mb", MaxFile>>20)
	}
	if !utf8.Valid(raw) {
		return l, 0, msg.E("The file is not UTF-8 text.")
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(string(raw), "\ufeff")), &l); err != nil {
		return l, 0, msg.E("This is not a language file: {err}", "err", err)
	}
	if !codeShape.MatchString(l.Code) {
		return l, 0, msg.E("The language code is missing or not valid. Examples: fr, pt-BR.")
	}
	if l.Name = texts.Clean(l.Name); l.Name == "" || utf8.RuneCountInString(l.Name) > 60 {
		return l, 0, msg.E("The language name is missing or longer than 60 characters.")
	}
	if _, ok := version.ReadRelease(l.Version); l.Version != "" && !ok {
		return l, 0, msg.E("The version in the file must be that of a Sugaar, such as {example}.", "example", source.Version)
	}
	known := map[string]bool{}
	for _, id := range IDs {
		known[id] = true
	}
	clean, unknown, problems := map[string]Forms{}, 0, []msg.M{}
	for _, id := range slices.Sorted(maps.Keys(l.Messages)) {
		if !known[id] {
			unknown++
			continue
		}
		f, err := check(id, l.Messages[id])
		if err != nil {
			problems = append(problems, msg.T("«{text}»: {err}", "text", short(id), "err", err))
		} else if len(f) > 0 {
			clean[id] = f
		}
	}
	if n := len(problems); n > 0 {
		return l, unknown, msg.E("{n} translation has a problem: {list}|{n} translations have problems: {list}", "n", n, "list", msg.Join("; ", problems[:min(n, maxShown)]...))
	}
	l.Messages = clean
	return l, unknown, nil
}

// Current leaves out what does not fit this version of the program.
func Current(l Language) Language {
	clean := map[string]Forms{}
	for _, id := range IDs {
		if f, has := l.Messages[id]; has {
			if f, err := check(id, f); err == nil && len(f) > 0 {
				clean[id] = f
			}
		}
	}
	l.Messages = clean
	return l
}

// Template is a file to fill in: every text, still without a translation.
func Template() Language { return Complete(Language{Code: "xx"}) }

// Complete is the file to go on translating: every text of this version, with the missing ones empty. English, the one
// to look at, has its own.
func Complete(l Language) Language {
	all := map[string]Forms{}
	for _, id := range IDs {
		f, has := l.Messages[id]
		if !has {
			one, many, plural := strings.Cut(id, "|")
			if l.Code != Default {
				one, many = "", ""
			}
			if f = (Forms{"other": one}); plural {
				f = Forms{"one": one, "other": many}
			}
		}
		all[id] = f
	}
	l.Messages, l.Version = all, source.Version
	return l
}

// check leaves out empty translations: that is how a template comes, and they are shown in English.
func check(id string, f Forms) (Forms, error) {
	one, many, plural := strings.Cut(id, "|")
	want := hole.FindAllString(one+many, -1)
	tags := tag.FindAllString(one, -1)
	slices.Sort(tags)
	out := Forms{}
	for form, s := range f {
		if strings.TrimSpace(s) == "" {
			continue
		}
		switch {
		case !slices.Contains(allForms, form):
			return nil, msg.E("the plural form {form} does not exist", "form", short(form))
		case !plural && form != "other":
			return nil, msg.E("it does not change with a number")
		case utf8.RuneCountInString(s) > maxText:
			return nil, msg.E("it is too long")
		case strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) && r != '\n' }):
			return nil, msg.E("it has invisible control characters")
		}
		has := hole.FindAllString(s, -1)
		for _, h := range has {
			if !slices.Contains(want, h) {
				return nil, msg.E("{hole} is not in the original", "hole", h)
			}
		}
		if msg.Repeats(s) {
			return nil, msg.E("it uses the same data twice")
		}
		for _, h := range want {
			// "one" may say it in words: «a row» instead of «{n} row».
			if !slices.Contains(has, h) && !(h == "{n}" && form != "other") {
				return nil, msg.E("{hole} is missing", "hole", h)
			}
		}
		// The same formatting as the original and nothing else: a file must not bring links or images.
		ts := tag.FindAllString(s, -1)
		if slices.Sort(ts); !slices.Equal(ts, tags) || loose(s) > loose(id) {
			return nil, msg.E("the formatting is not the same as in the original")
		}
		out[form] = s
	}
	if len(out) > 0 && out["other"] == "" {
		return nil, msg.E("the plural form {form} is missing", "form", "other")
	}
	return out, nil
}

// loose counts angle brackets that are not part of a tag, such as those of one left open.
func loose(s string) int {
	s = tag.ReplaceAllString(s, "")
	return strings.Count(s, "<") + strings.Count(s, ">")
}

func short(s string) string { return texts.Shorten(s, 60) }

// In gives the translations for the terminal. The page has the rules of every language; here one and
// other are enough, which is what the built-in languages need.
func In(code string) msg.Lookup {
	l, ok := BuiltIn[code]
	if !ok {
		base, _, _ := strings.Cut(code, "-")
		if l, ok = BuiltIn[base]; !ok {
			return nil
		}
	}
	return l.Lookup()
}

// Lookup only tells one from the rest.
func (l Language) Lookup() msg.Lookup {
	return func(id string, n float64, plural bool) string {
		f := l.Messages[id]
		if s := f["one"]; plural && n == 1 && s != "" {
			return s
		}
		return f["other"]
	}
}
