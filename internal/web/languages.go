package web

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/vcarulla/sugaar/internal/i18n"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

type languageInfo struct {
	Code       string `json:"code"`
	Name       string `json:"name"`
	Version    string `json:"version"` // of Sugaar, whose texts it was made with
	Custom     bool   `json:"custom"`  // added to this installation
	Translated int    `json:"translated"`
	Total      int    `json:"total"`
}

func info(l i18n.Language, custom bool) languageInfo {
	n := len(l.Messages)
	if l.Code == i18n.Default {
		n = len(i18n.IDs)
	}
	return languageInfo{l.Code, l.Name, l.Version, custom, n, len(i18n.IDs)}
}

// addedLanguages by code. Those that come with the program are kept without texts, so that they are always the
// ones of this version; a file with the same code is used instead.
func addedLanguages(ctx context.Context, q vault.Querier) (map[string]i18n.Language, error) {
	out := map[string]i18n.Language{}
	_, err := vault.Read(ctx, q, "SELECT code, data FROM language", func(r *sql.Rows, _ *struct{}) error {
		var code string
		var b []byte
		if err := r.Scan(&code, &b); err != nil {
			return err
		}
		if len(b) == 0 {
			if l, has := i18n.BuiltIn[code]; has {
				out[code] = l
			}
			return nil
		}
		// Checked again: the texts of this version may not be those it was loaded with. What no longer
		// fits is shown in English.
		var l i18n.Language
		if err := json.Unmarshal(b, &l); err != nil {
			return err
		}
		l = i18n.Current(l)
		out[l.Code] = l
		return nil
	})
	return out, err
}

// notAdded are the ones that come with the program and nobody added here.
func notAdded(ctx context.Context, q vault.Querier) ([]languageInfo, error) {
	out, added := []languageInfo{}, map[string]bool{i18n.Default: true}
	_, err := vault.Read(ctx, q, "SELECT code FROM language", func(r *sql.Rows, _ *struct{}) error {
		var code string
		err := r.Scan(&code)
		added[code] = true
		return err
	})
	for code, l := range i18n.BuiltIn {
		if !added[code] {
			out = append(out, info(l, false))
		}
	}
	return sorted(out), err
}

// sorted puts English first, because it is the default one.
func sorted(xs []languageInfo) []languageInfo {
	slices.SortFunc(xs, func(a, b languageInfo) int {
		if (a.Code == i18n.Default) != (b.Code == i18n.Default) {
			if a.Code == i18n.Default {
				return -1
			}
			return 1
		}
		return strings.Compare(strings.ToLower(a.Name)+a.Code, strings.ToLower(b.Name)+b.Code)
	})
	return xs
}

// languages can be read before signing in: they are the texts of the program, nothing private.
func (s *Server) languages(m *http.ServeMux) {
	m.HandleFunc("GET /api/languages", func(w http.ResponseWriter, r *http.Request) {
		added, err := addedLanguages(r.Context(), s.b)
		if err != nil {
			fail(w, err)
			return
		}
		out := []languageInfo{}
		out = append(out, info(i18n.BuiltIn[i18n.Default], false))
		for _, l := range added {
			out = append(out, info(l, true))
		}
		respond(w, http.StatusOK, sorted(out))
	})
	// one answers with a language that is here, as show leaves it.
	one := func(path string, show func(i18n.Language) i18n.Language) {
		m.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			added, err := addedLanguages(r.Context(), s.b)
			if err != nil {
				fail(w, err)
				return
			}
			added[i18n.Default] = i18n.BuiltIn[i18n.Default]
			l, has := added[r.PathValue("code")]
			if !has {
				respond(w, http.StatusNotFound, map[string]any{"error": msg.T("That language is not here.")})
				return
			}
			respond(w, http.StatusOK, show(l))
		})
	}
	one("GET /api/languages/{code}", func(l i18n.Language) i18n.Language { return l })
	one("GET /api/languages/{code}/file", i18n.Complete)
	m.HandleFunc("GET /api/languages/template", func(w http.ResponseWriter, _ *http.Request) {
		respond(w, http.StatusOK, i18n.Template())
	})
}

// addLanguage saves a file, or replaces the one with the same code.
func (s *Server) addLanguage(r *http.Request, user string) (any, error) {
	p, err := ReadBody[struct{ Text string }](r)
	if err != nil {
		return nil, err
	}
	l, unknown, err := i18n.Read([]byte(p.Text))
	if err != nil {
		return nil, err
	}
	if l.Code == i18n.Default {
		return nil, msg.E("English is the language of the program itself: it cannot be replaced.")
	}
	if len(l.Messages) == 0 {
		return nil, msg.E("The file has no translations.")
	}
	b, err := json.Marshal(l)
	if err != nil {
		return nil, err
	}
	ctx := r.Context()
	err = s.b.Tx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM language WHERE code<>?", l.Code).Scan(&n); err != nil {
			return err
		}
		if n >= i18n.MaxCustom {
			return msg.E("There are already {max} languages, which is the limit. Remove one first.", "max", i18n.MaxCustom)
		}
		if _, err := tx.ExecContext(ctx, "INSERT OR REPLACE INTO language VALUES(?,?)", l.Code, string(b)); err != nil {
			return err
		}
		return vault.LogAction(ctx, tx, user, msg.T("languages: loaded"), msg.Text(l.Name+" ("+l.Code+")"))
	})
	x := info(l, true)
	return map[string]any{"code": x.Code, "name": x.Name, "translated": x.Translated, "total": x.Total, "unknown": unknown}, err
}

// includeLanguage adds one of those that come with the program.
func includeLanguage(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct{ Code string }](r)
	if err != nil {
		return action, detail, err
	}
	l, has := i18n.BuiltIn[p.Code]
	if !has || p.Code == i18n.Default {
		return action, detail, msg.E("That language is not here.")
	}
	x, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO language VALUES(?,'')", p.Code)
	if err != nil {
		return action, detail, err
	}
	if n, err := x.RowsAffected(); err != nil || n == 0 {
		return action, detail, cmp.Or(err, msg.E("That language was already added."))
	}
	return msg.T("languages: added"), msg.Text(l.Name + " (" + l.Code + ")"), nil
}

func removeLanguage(ctx context.Context, tx *sql.Tx, r *http.Request) (action, detail msg.M, err error) {
	p, err := ReadBody[struct{ Code string }](r)
	if err != nil {
		return action, detail, err
	}
	var code string
	err = tx.QueryRowContext(ctx, "DELETE FROM language WHERE code=? RETURNING code", p.Code).Scan(&code)
	if errors.Is(err, sql.ErrNoRows) {
		return action, detail, msg.E("That language is not here.")
	} else if err != nil {
		return action, detail, err
	}
	// Whoever had it goes back to the one of the browser.
	if _, err := tx.ExecContext(ctx, "UPDATE user SET language='' WHERE language=?", code); err != nil {
		return action, detail, err
	}
	return msg.T("languages: removed"), msg.Text(code), nil
}

// chooseLanguage of the person signed in. Empty follows the browser.
func (s *Server) chooseLanguage(r *http.Request, user string) error {
	p, err := ReadBody[struct{ Code string }](r)
	if err != nil {
		return err
	}
	if p.Code != "" {
		added, err := addedLanguages(r.Context(), s.b)
		if err != nil {
			return err
		}
		_, has := added[p.Code]
		if !has && p.Code != i18n.Default {
			return msg.E("That language is not here.")
		}
	}
	_, err = s.b.ExecContext(r.Context(), "UPDATE user SET language=? WHERE name=?", p.Code, user)
	return err
}
