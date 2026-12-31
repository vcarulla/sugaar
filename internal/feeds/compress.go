package feeds

import (
	"bytes"
	"compress/flate"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/vcarulla/sugaar/internal/version"
)

// What repeats the most in descriptions and links. Changing it means downloading everything again.
const frequent = `via the component parameter Cross-site scripting (XSS) vulnerability in the following versions: ` +
	`The manipulation of the argument leads to sql injection. The attack can be launched remotely. The exploit has been disclosed to the public and may be used. ` +
	`In the Linux kernel, the following vulnerability has been resolved: Improper Neutralization of Input During Web Page Generation ` +
	`allows remote attackers to execute arbitrary code or cause a denial of service (memory corruption and application crash) via a crafted ` +
	`allows an unauthenticated attacker to This issue affects versions prior to before and earlier. ` +
	`[["https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/",["Mailing List","Third Party Advisory"]],` +
	`["https://www.oracle.com/security-alerts/cpu",["https://access.redhat.com/errata/RHSA-",["https://security.gentoo.org/glsa/",` +
	`["http://www.securityfocus.com/bid/",["Third Party Advisory","VDB Entry"]],["https://git.kernel.org/stable/c/",["Patch"]],` +
	`["https://www.wordfence.com/threat-intel/vulnerabilities/id/",["https://plugins.trac.wordpress.org/browser/",["https://vuldb.com/?id.",` +
	`["https://github.com/",["Exploit","Issue Tracking","Patch","Vendor Advisory"]],["https://github.com//security/advisories/GHSA-",["Vendor Advisory"]]]`

type compressor struct {
	z   *flate.Writer
	out bytes.Buffer
}

func newCompressor() *compressor {
	z, err := flate.NewWriterDict(nil, 6, []byte(frequent))
	if err != nil {
		panic(err)
	}
	return &compressor{z: z}
}

func (c *compressor) compress(s string) []byte {
	c.out.Reset()
	c.z.Reset(&c.out)
	io.WriteString(c.z, s) // to memory: it does not fail
	c.z.Close()
	return bytes.Clone(c.out.Bytes())
}

func open(b []byte) (string, error) {
	// Limited in case the file is damaged.
	x, err := io.ReadAll(io.LimitReader(flate.NewReaderDict(bytes.NewReader(b), []byte(frequent)), 32<<20))
	return string(x), err
}

func (c *compressor) detail(description, refs string) []byte {
	return c.compress(noControl(description) + "\x00" + noControl(refs))
}

// noControl: the lists are written by third parties, and a separator inside a text would damage the row.
func noControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, s)
}

// Detail opens the description of a CVE and its references, in JSON.
func Detail(b []byte) (description, refs string, err error) {
	s, err := open(b)
	d, r, has := strings.Cut(s, "\x00")
	if err == nil && !has {
		err = errors.New("damaged detail")
	}
	return d, r, err
}

const (
	fieldSep = "\x1f"
	ruleSep  = "\x1e"
)

// ranges puts together the rules of a product in a CVE: some bring thousands of single versions.
func (c *compressor) ranges(rs []version.Rule) []byte {
	rows := make([]string, len(rs))
	for i, r := range rs {
		fields := []string{r.Version, r.Patch, r.Edition, r.FromInc, r.FromExc, r.ToInc, r.ToExc, r.Systems}
		for j := range fields {
			fields[j] = noControl(fields[j])
		}
		rows[i] = strings.Join(fields, fieldSep)
	}
	slices.Sort(rows)
	raw := strings.Join(slices.Compact(rows), ruleSep)
	if len(raw) > 60 {
		if z := c.compress(raw); len(z) < len(raw) {
			return append([]byte{1}, z...)
		}
	}
	return append([]byte{0}, raw...)
}

// Ranges opens what ranges stored.
func Ranges(b []byte, cve, cpe string) ([]version.Rule, error) {
	if len(b) == 0 {
		return nil, errors.New("damaged ranges")
	}
	s := string(b[1:])
	if b[0] == 1 {
		var err error
		if s, err = open(b[1:]); err != nil {
			return nil, err
		}
	}
	var rs []version.Rule
	for f := range strings.SplitSeq(s, ruleSep) {
		c := strings.Split(f, fieldSep)
		if len(c) == 7 { // stored before the system was recorded
			c = append(c, "")
		}
		if len(c) != 8 {
			return nil, errors.New("damaged ranges")
		}
		rs = append(rs, version.Rule{CVE: cve, CPE: cpe, Version: c[0], Patch: c[1], Edition: c[2],
			FromInc: c[3], FromExc: c[4], ToInc: c[5], ToExc: c[6], Systems: c[7]})
	}
	return rs, nil
}
