package feeds

import (
	"bytes"
	"cmp"
	"compress/bzip2"
	"context"
	"database/sql"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/vault"
)

// Distros with a published list of patches, and their code names.
var Distros = map[[2]string]string{
	{"ubuntu", "20.04"}: "focal",
	{"ubuntu", "22.04"}: "jammy",
	{"ubuntu", "24.04"}: "noble",
	{"ubuntu", "26.04"}: "resolute",
	{"debian", "11"}:    "bullseye",
	{"debian", "12"}:    "bookworm",
	{"debian", "13"}:    "trixie",
}

func packageTasks(b *vault.Vault, distros [][2]string) []task {
	var ts []task
	var debian []string
	microsoft := false
	for _, d := range distros {
		name, has := Distros[d]
		switch {
		case strings.HasPrefix(d[0], "windows"):
			if !microsoft {
				ts, microsoft = append(ts, microsoftTask(b)), true
			}
		case has && d[0] == "ubuntu":
			ts = append(ts, simple("pkg:ubuntu:"+d[1], eachDay, download("ubuntu", "com.ubuntu."+name+".usn.oval.xml.bz2",
				func(ctx context.Context, c []byte) (int, error) { return LoadUbuntu(ctx, b, d[1], c) })))
		case has:
			debian = append(debian, d[1])
		}
	}
	// Debian publishes a single file: it is downloaded once and serves all its versions.
	var raw []byte
	var downloaded file
	for _, v := range debian {
		ts = append(ts, simple("pkg:debian:"+v, eachDay, func(ctx context.Context) (int, error) {
			if raw == nil {
				var err error
				dir := address(ctx, "debian")
				if raw, err = bring(ctx, dir); err != nil {
					return 0, err
				}
				downloaded = registered(ctx, dir)
			}
			reuse(ctx, downloaded)
			n, err := LoadDebian(reviewing(ctx, downloaded.address), b, v, raw)
			if err == nil {
				used(ctx, downloaded.address, n)
			}
			return n, err
		}))
	}
	return ts
}

type fix struct {
	cve, source, fixed string
	pro                bool
}

type cveData struct {
	score                                   any
	scoreVer, published, text, vector, refs string
}

func savePackages(ctx context.Context, b *vault.Vault, distro, origin string, fixes map[fix]bool, cves map[string]cveData) (int, error) {
	return len(fixes), b.Sources.Tx(ctx, func(tx *sql.Tx) error {
		before, err := count(ctx, tx, "SELECT count(*) FROM pkg_rule WHERE distro=?", distro)
		if err != nil {
			return err
		}
		if err := halt(ctx, before-len(fixes), before, 100, 0.1,
			msg.T("{n} of {total} patches would disappear", "n", before-len(fixes), "total", before)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM pkg_rule WHERE distro=?", distro); err != nil {
			return err
		}
		err = insert(ctx, tx, "INSERT INTO pkg_rule VALUES(?,?,?,?,?)", func(put func(...any) error) error {
			for a := range fixes {
				if err := put(distro, a.cve, a.source, a.fixed, a.pro); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		if err := saveCVE(ctx, tx, origin, cves); err != nil {
			return err
		}
		return vault.Stamp(ctx, tx, "pkg:"+distro, strconv.Itoa(len(fixes)))
	})
}

// saveCVE fills in the CVEs that NVD does not have, and the score of the ones NVD has not analyzed yet.
func saveCVE(ctx context.Context, tx *sql.Tx, origin string, cves map[string]cveData) error {
	c := newCompressor()
	ours := "cve.state IN ('Ubuntu', 'Debian', 'Microsoft')"
	return insert(ctx, tx, `INSERT INTO cve VALUES(?,?,?,?,'',?,'',?,'',?,'','') ON CONFLICT(cve) DO UPDATE SET
			cvss=coalesce(excluded.cvss, cvss),
			cvss_ver=iif(excluded.cvss IS NULL, cvss_ver, excluded.cvss_ver),
			vector=iif(excluded.cvss IS NULL, vector, excluded.vector),
			published=iif(excluded.published='' OR NOT `+ours+`, published, excluded.published),
			detail=iif(length(excluded.detail)>length(detail) AND `+ours+`, excluded.detail, detail)
			WHERE cve.cvss IS NULL OR `+ours, func(put func(...any) error) error {
		for cve, d := range cves {
			if err := put(cve, d.score, d.scoreVer, d.published, d.vector, origin, c.detail(d.text, d.refs)); err != nil {
				return err
			}
		}
		return nil
	})
}

type criteria struct {
	Criterion []struct {
		Comment string `xml:"comment,attr"`
	} `xml:"criterion"`
	Criteria []criteria `xml:"criteria"`
}

func (c criteria) walk(f func(string)) {
	for _, x := range c.Criterion {
		f(x.Comment)
	}
	for _, x := range c.Criteria {
		x.walk(f)
	}
}

type definition struct {
	Class       string `xml:"class,attr"`
	Description string `xml:"metadata>description"`
	References  []struct {
		URL string `xml:"ref_url,attr"`
	} `xml:"metadata>reference"`
	CVEs []struct {
		ID     string `xml:",chardata"`
		URL    string `xml:"href,attr"`
		Score  string `xml:"cvss_score,attr"`
		Vector string `xml:"cvss_vector,attr"`
		Date   string `xml:"public,attr"`
	} `xml:"metadata>advisory>cve"`
	Criteria criteria `xml:"criteria"`
}

var (
	fixShape = regexp.MustCompile(`^(\S+) (?:source package|kernel) in (\S+?),? (?:is|was) .*has been fixed \(note: '([^']+)'\)`)
	cveGroup = regexp.MustCompile(`\(([^()]*CVE-[^()]*)\)`)
	cveShape = regexp.MustCompile(`CVE-\d+-\d+`)
	verCVSS  = regexp.MustCompile(`^CVSS:(\d\.\d)`)
)

// vectorVersion tells which CVSS a vector is written in, or empty: the old ones do not say it.
func vectorVersion(vector string) string {
	if m := verCVSS.FindStringSubmatch(vector); m != nil {
		return m[1]
	}
	return ""
}

// stretches splits the text that comes before each "(CVE-..., CVE-...)": a notice groups several.
func stretches(text string) map[string]string {
	out, from := map[string]string{}, 0
	for _, m := range cveGroup.FindAllStringSubmatchIndex(text, -1) {
		previous := strings.Trim(text[from:m[0]], " .,") + "."
		for _, cve := range cveShape.FindAllString(text[m[2]:m[3]], -1) {
			if _, has := out[cve]; !has {
				out[cve] = previous
			}
		}
		from = m[1]
	}
	return out
}

func LoadUbuntu(ctx context.Context, b *vault.Vault, version string, raw []byte) (int, error) {
	fixes, cves := map[fix]bool{}, map[string]cveData{}
	d := xml.NewDecoder(io.LimitReader(bzip2.NewReader(bytes.NewReader(raw)), maxDownload))
	for {
		t, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return 0, err
		}
		start, ok := t.(xml.StartElement)
		if !ok || start.Name.Local != "definition" {
			continue
		}
		var def definition
		if err := d.DecodeElement(&def, &start); err != nil {
			return 0, err
		}
		if def.Class != "patch" {
			continue
		}
		text := strings.Join(strings.Fields(def.Description), " ")
		general, _, _ := strings.Cut(text, "Update Instructions")
		own, notice := stretches(text), ""
		if len(def.References) > 0 {
			notice = def.References[0].URL
		}
		var patches []fix // the same for all the CVEs of the notice
		def.Criteria.walk(func(s string) {
			if m := fixShape.FindStringSubmatch(s); m != nil {
				patches = append(patches, fix{source: m[1], fixed: m[3], pro: strings.Contains(m[2], "esm")})
			}
		})
		for _, c := range def.CVEs {
			for _, p := range patches {
				p.cve = c.ID
				fixes[p] = true
			}
			x := cveData{vector: c.Vector, scoreVer: vectorVersion(c.Vector), text: cmp.Or(own[c.ID], general),
				refs: references([2]any{c.URL, []string{}}, [2]any{notice, []string{"Vendor Advisory"}})}
			if n, err := strconv.ParseFloat(c.Score, 64); err == nil && score(n) {
				x.score = n
			}
			if f := c.Date; len(f) >= 8 {
				x.published = day(f[:4] + "-" + f[4:6] + "-" + f[6:8])
			}
			cves[c.ID] = x
		}
	}
	if len(fixes) < 100 && version != "26.04" {
		return 0, msg.E("the list for Ubuntu {version} is incomplete: {n} row|the list for Ubuntu {version} is incomplete: {n} rows", "version", version, "n", len(fixes))
	}
	return savePackages(ctx, b, "ubuntu:"+version, "Ubuntu", fixes, cves)
}

func LoadDebian(ctx context.Context, b *vault.Vault, version string, raw []byte) (int, error) {
	var data map[string]map[string]struct {
		Description string
		Releases    map[string]struct {
			Status, Urgency string
			Fixed           string `json:"fixed_version"`
		}
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return 0, err
	}
	if len(data) < 1000 {
		return 0, msg.E("the Debian list is incomplete: {n} package|the Debian list is incomplete: {n} packages", "n", len(data))
	}
	release := Distros[[2]string{"debian", version}]
	fixes, cves := map[fix]bool{}, map[string]cveData{}
	for source, byCVE := range data {
		for cve, d := range byCVE {
			r := d.Releases[release]
			// Version 0: it was never affected. "unimportant": Debian does not consider it a vulnerability.
			if r.Status != "resolved" || r.Fixed == "" || r.Fixed == "0" || r.Urgency == "unimportant" ||
				!strings.HasPrefix(cve, "CVE-") {
				continue
			}
			fixes[fix{cve, source, r.Fixed, false}] = true
			cves[cve] = cveData{text: strings.Join(strings.Fields(d.Description), " "),
				refs: references([2]any{debianCardURL + cve, []string{"Vendor Advisory"}})}
		}
	}
	return savePackages(ctx, b, "debian:"+version, "Debian", fixes, cves)
}

const debianCardURL = "https://security-tracker.debian.org/tracker/"
