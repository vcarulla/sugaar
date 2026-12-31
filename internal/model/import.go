package model

import (
	"cmp"
	"encoding/csv"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/texts"
)

// ImportedRow is a row of a CSV, with whatever has to be fixed in it.
type ImportedRow struct {
	Row
	Line      int   `json:"line"`
	Error     msg.M `json:"error"`
	Duplicate bool  `json:"repeat"`
}

const maxImport = 20_000

// ReadImport parses a CSV separated by commas, semicolons or tabs. It saves nothing.
func ReadImport(raw string, inventory []Row) ([]ImportedRow, error) {
	raw = strings.TrimPrefix(raw, "\ufeff")
	first, _, _ := strings.Cut(raw, "\n")
	l := csv.NewReader(strings.NewReader(raw))
	for _, s := range ",;\t" {
		if strings.Count(first, string(s)) > strings.Count(first, string(l.Comma)) {
			l.Comma = s
		}
	}
	l.FieldsPerRecord = -1
	hdr, err := l.Read()
	if err != nil {
		return nil, msg.E("The file is empty or is not a CSV.")
	}
	place := map[string]int{}
	for i, name := range hdr {
		name = strings.ToLower(texts.Clean(name))
		c := name
		if c == "host" {
			c = "component"
		}
		if _, has := place[c]; has {
			return nil, msg.E("The column «{column}» is repeated.", "column", name)
		}
		place[c] = i
	}
	for _, c := range [][2]string{{"product", "product"}, {"version", "version"}, {"component", "host"}} {
		if _, has := place[c[0]]; !has {
			return nil, msg.E("The column «{column}» is missing from the first line.", "column", c[1])
		}
	}
	type key struct{ product, version, component string }
	keyOf := func(f Row) key { return key{f.Product, f.Version, f.Component} }
	seen := map[key]bool{}
	for _, f := range inventory {
		seen[keyOf(f)] = true
	}
	out := []ImportedRow{}
	for {
		r, err := l.Read()
		if errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			var e *csv.ParseError
			if errors.As(err, &e) {
				return nil, msg.E("Line {line} has unclosed or misplaced quotes.", "line", e.Line)
			}
			return nil, err
		}
		if !slices.ContainsFunc(r, func(s string) bool { return strings.TrimSpace(s) != "" }) {
			continue // empty line of a spreadsheet
		}
		if len(out) == maxImport {
			return nil, msg.E("The file has too many rows: the limit is {max}.", "max", maxImport)
		}
		value := func(c, fallback string) string {
			if i, has := place[c]; has && i < len(r) && strings.TrimSpace(r[i]) != "" {
				return r[i]
			}
			return fallback
		}
		x := ImportedRow{Row: Row{Product: nameOf(value("product", "")), Version: value("version", "?"),
			Component: value("component", ""), Environment: value("environment", ""),
			Exposure: strings.ToLower(texts.Clean(value("exposure", "unknown"))), Seen: value("seen", Today()), Note: value("note", "")}}
		x.Line, _ = l.FieldPos(0)
		if len(r) != len(hdr) {
			x.Error = msg.T("The number of columns does not match the first line.")
		} else if err := cmp.Or(x.Row.Clean(), x.Row.Dates(Row{}, Today())); err != nil {
			x.Error = msg.Of(err)
		} else if k := keyOf(x.Row); seen[k] {
			x.Duplicate = true
		} else {
			seen[k] = true
		}
		out = append(out, x)
	}
	if len(out) == 0 {
		return nil, msg.E("The file has no rows.")
	}
	return out, nil
}

// nameOf recognizes a product written in a file. An unknown one is not lost: it stays unevaluated.
func nameOf(s string) string {
	s = texts.Clean(s)
	for _, x := range []string{s, strings.ToLower(s)} {
		if s == "" || catalog.Valid(x) {
			return x
		}
	}
	if c := catalog.Common(s); c != "" {
		return c
	}
	return catalog.Unlisted + s
}
