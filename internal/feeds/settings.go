package feeds

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

// Official is a public list that Sugaar knows.
type Official struct {
	ID      string `json:"id"`
	Address string `json:"address"`
	Folder  bool   `json:"folder"` // the address is the common beginning of several files
}

var Officials = []Official{
	{"kev", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", false},
	{"epss", "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", false},
	{"nvd", "https://nvd.nist.gov/feeds/json/cve/2.0/", true},
	{"eol", "https://endoflife.date/api/v1/products/full", false},
	{"ubuntu", "https://security-metadata.canonical.com/oval/", true},
	{"debian", "https://security-tracker.debian.org/tracker/data/json", false},
	{"microsoft", "https://api.msrc.microsoft.com/cvrf/v3.0/", true},
}

func official(id string) (Official, bool) {
	i := slices.IndexFunc(Officials, func(o Official) bool { return o.ID == id })
	if i < 0 {
		return Official{}, false
	}
	return Officials[i], true
}

// Setting is what was chosen for a list. Empty: turned on and from its official site.
type Setting struct {
	Disabled bool   `json:"disabled"`
	Address  string `json:"address"`
}

// ValidateAddress only accepts https and no credentials, which would be in plain sight in the history.
func ValidateAddress(s string, folder bool) error {
	u, err := url.Parse(s)
	switch {
	case err != nil || u.Host == "" || len(s) > 500:
		return msg.E("The address is not valid.")
	case u.Scheme != "https":
		return msg.E("The address has to start with https://")
	case u.User != nil:
		return msg.E("The address cannot include a user name or a password.")
	case u.Fragment != "" || folder && (u.RawQuery != "" || !strings.HasSuffix(u.Path, "/")):
		return msg.E("This source has several files: the address has to be a folder and end in /")
	}
	return nil
}

func ReadSettings(ctx context.Context, q vault.Querier) (map[string]Setting, error) {
	as := map[string]Setting{}
	_, err := vault.Read(ctx, q, "SELECT substr(key, 8), value FROM setting WHERE key LIKE 'source:%'", func(r *sql.Rows, _ *struct{}) error {
		var id, v string
		if err := r.Scan(&id, &v); err != nil {
			return err
		}
		var a Setting
		err := json.Unmarshal([]byte(v), &a)
		as[id] = a
		return err
	})
	return as, err
}

func SaveSetting(ctx context.Context, q vault.Querier, id string, a Setting) error {
	o, has := official(id)
	if !has {
		return msg.E("That source does not exist.")
	}
	if a.Address = strings.TrimSpace(a.Address); a.Address == o.Address {
		a.Address = ""
	}
	if a.Address != "" {
		if err := ValidateAddress(a.Address, o.Folder); err != nil {
			return err
		}
	}
	v, err := json.Marshal(a)
	if err == nil {
		_, err = q.ExecContext(ctx, "INSERT OR REPLACE INTO setting VALUES(?,?)", "source:"+id, string(v))
	}
	return err
}

// madeBy tells which source a meta mark belongs to.
func madeBy(key string) string {
	switch p := strings.Split(key, ":"); {
	case p[0] == "index":
		return "nvd"
	case p[0] == "msrc" || key == "pkg:windows":
		return "microsoft"
	case p[0] == "pkg":
		return p[1]
	case p[0] == "custom":
		return key
	default:
		return p[0]
	}
}

// ChangedSite prepares a source to be downloaded from another address. NVD and Microsoft are stored
// in parts: they start from scratch so as not to mix two origins. The others are replaced whole, and
// the previous data helps notice if the new list is very different.
func ChangedSite(ctx context.Context, b *vault.Vault, id string) error {
	if id == "nvd" || id == "microsoft" {
		return Remove(ctx, b, id)
	}
	return Expire(ctx, b, id)
}

// Expire makes the next update look at a source again.
func Expire(ctx context.Context, b *vault.Vault, id string) error {
	return b.Sources.Tx(ctx, func(tx *sql.Tx) error {
		return byMark(ctx, tx, id, "UPDATE meta SET time=0 WHERE key=?")
	})
}

// marksOf lists the meta marks of a source.
func marksOf(ctx context.Context, q vault.Querier, id string) ([]string, error) {
	keys, err := vault.Read(ctx, q, "SELECT key FROM meta", scanText)
	return slices.DeleteFunc(keys, func(k string) bool { return madeBy(k) != id }), err
}

// byMark runs a statement for each mark of a source.
func byMark(ctx context.Context, tx *sql.Tx, id, statement string) error {
	keys, err := marksOf(ctx, tx, id)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if _, err := tx.ExecContext(ctx, statement, k); err != nil {
			return err
		}
	}
	return nil
}

// Remove takes out the data of a source that was turned off, so it stops having an effect.
func Remove(ctx context.Context, b *vault.Vault, id string) error {
	statements := map[string]string{
		"kev": "DELETE FROM kev", "epss": "DELETE FROM epss", "eol": "DELETE FROM support; DELETE FROM known",
		"ubuntu":    "DELETE FROM pkg_rule WHERE distro LIKE 'ubuntu:%'",
		"debian":    "DELETE FROM pkg_rule WHERE distro LIKE 'debian:%'",
		"microsoft": "DELETE FROM pkg_rule WHERE distro LIKE 'windows%'",
		// The vulnerabilities of the packages are filled in with NVD data: they have to be read again
		// without it. The patches stay, because they are the reference to notice a sudden change.
		"nvd": "DELETE FROM rule; DELETE FROM product; DELETE FROM cve; " +
			"UPDATE meta SET time=0, value=iif(key LIKE 'msrc:%', '', value) WHERE key LIKE 'pkg:%' OR key LIKE 'msrc:%'",
	}
	s, has := statements[id]
	if !has {
		return errors.New("unknown source: " + id)
	}
	return b.Sources.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s); err != nil {
			return err
		}
		return byMark(ctx, tx, id, "DELETE FROM meta WHERE key=?")
	})
}
