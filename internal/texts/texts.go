// Package texts cleans and measures everything a person can type or upload.
package texts

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/vcarulla/sugaar/internal/msg"
)

// Maximum lengths, in characters. The page uses the same ones: a test checks it.
const (
	Product     = 250
	Version     = 100
	Host        = 250 // typed ones are limited to 100; those built by an agent may add the container
	Environment = 60
	Note        = 250
	Origin      = 500
	Reason      = 500
	Owner       = 100
	HostNote    = 500
)

// Clean collapses spaces and removes what cannot be seen: control characters, those that reverse the
// text and zero-width ones, which make two different names look the same.
func Clean(s string) string {
	s = strings.Map(func(r rune) rune {
		// The two that are kept join letters in some languages and in emoji.
		if unicode.Is(unicode.Cf, r) && r != '\u200c' && r != '\u200d' {
			return -1
		}
		return r
	}, s)
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
}

// First keeps the first n letters.
func First(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// Shorten does the same and shows that something is missing.
func Shorten(s string, n int) string {
	if x := First(s, n); x != s {
		return x + "…"
	}
	return s
}

// Measure says which field is too long and what its limit is.
func Measure(field msg.M, s string, maximum int) error {
	if utf8.RuneCountInString(s) > maximum {
		return msg.E("The text in «{field}» is too long: the limit is {max} characters.", "field", field, "max", maximum)
	}
	return nil
}
