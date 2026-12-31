package report

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	ver "github.com/vcarulla/sugaar/internal/version"
)

// Read-only. The empty caches make apt work in memory and write nothing on the host.
const dpkgScript = `
dpkg-query -W -f '${db:Status-Abbrev}|${source:Package}|${source:Version}|${Package}|${Version}\n' | sed -n 's/^ii *|/pkg /p' | sort -u
dpkg-query -W -f '${db:Status-Abbrev}|${Version}\n' 'linux-image-[0-9]*' 2>/dev/null | sed -n 's/^ii *|/kernels /p'
dpkg-query -W -f '${source:Package}|${Version}\n' "linux-image-$(uname -r)" 2>/dev/null | sed "s/^/kernel $(uname -r)|/"
[ -e /var/run/reboot-required ] && echo "reboot $(sort -u /var/run/reboot-required.pkgs 2>/dev/null | tr '\n' ' ')"
A="apt -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= list"
$A '?obsolete' 2>/dev/null | sed -n 's|^\([^/ ]*\)/.*|loose \1|p'
$A --upgradable 2>/dev/null | sed -n 's|^\([^/ ]*\)/.*|new \1|p'
echo "lists $(stat -c %Y /var/lib/apt/lists 2>/dev/null)"
# With --root it reads the files: the agent's service is isolated and cannot ask systemd.
U= E=1
eval "$(apt-config shell U APT::Periodic::Unattended-Upgrade E APT::Periodic::Enable 2>/dev/null)"
case "$U" in ""|0) ;; *) [ "$E" != 0 ] && [ "$(systemctl --root=/ is-enabled unattended-upgrades 2>/dev/null)" = enabled ] &&
  [ "$(systemctl --root=/ is-enabled apt-daily-upgrade.timer 2>/dev/null)" = enabled ] && echo auto ;; esac
echo end
`

// byVendor are packages that come from the vendor and not from Ubuntu or Debian: they are matched as
// products. The values are origin and product.
var byVendor = map[string][2]string{
	"docker-ce":             {"docker", "docker"},
	"pve-manager":           {"pve", "proxmox-ve"},
	"proxmox-backup-server": {"pbs", "proxmox-backup-server"},
	"cloudflared":           {"cloudflared", "cloudflared"},
	"unifi-native":          {"unifi-network", "unifi-network"},
	"vault":                 {"pkg/vault", "vault"},
	"consul":                {"pkg/consul", "consul"},
	"grafana":               {"pkg/grafana", "grafana"},
	"loki":                  {"pkg/loki", "loki"},
	"elasticsearch":         {"pkg/elasticsearch", "elasticsearch"},
	"kibana":                {"pkg/kibana", "kibana"},
	"logstash":              {"pkg/logstash", "logstash"},
	"jenkins":               {"pkg/jenkins", "jenkins"},
	"gitlab-ce":             {"pkg/gitlab", "gitlab"},
	"gitlab-ee":             {"pkg/gitlab", "gitlab"},
	"mongodb-org-server":    {"pkg/mongodb", "mongodb"},
}

var (
	versionIn       = regexp.MustCompile(`\d+(?:\.\d+)+(?:-(?:alpha|beta|rc)\.?\d*)?`)
	kernelSignature = regexp.MustCompile(`^linux-signed(-amd64|-arm64)?`)
)

func run(ctx context.Context, script string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, "/bin/sh", "-c", script)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	b, err := c.Output()
	return string(b), err
}

// readOSRelease gives ID, VERSION_ID and PRETTY_NAME.
func readOSRelease(raw string) (id, number, name string) {
	for l := range strings.Lines(raw) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION_ID":
			number = v
		case "PRETTY_NAME":
			name = v
		}
	}
	return
}

func (i *Report) linux(ctx context.Context) {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		i.notify(msg.T("Could not read which system this is"))
		return
	}
	id, num, name := readOSRelease(string(raw))
	if catalog.Of(id).System() && version.MatchString(num) {
		i.Products = append(i.Products, Product{Origin: ScopeSystem, Name: id, Version: num, Active: true})
	}
	if !number.MatchString(num) || id != "ubuntu" && id != "debian" {
		i.notify(msg.T("There is no list of patches for {system} yet: only the containers are reported", "system", fmt.Sprintf("%.100s", name)))
		return
	}
	out, err := run(ctx, dpkgScript)
	if err != nil || !strings.HasSuffix(out, "\nend\n") {
		i.notify(msg.T("Could not read the list of packages"))
		return
	}
	i.dpkg(id, num, name, out)
}

func (i *Report) dpkg(id, num, name, out string) {
	l := &model.Place{Distro: id, Version: num, Name: name, Packages: map[string]string{}, Loose: map[string]model.Loose{},
		Added: []string{}, Kernels: []string{}}
	type binary struct{ source, version, name string }
	var binaries []binary
	loose, unclear := map[string]bool{}, 0
	for line := range strings.Lines(out) {
		kind, text, _ := strings.Cut(strings.TrimRight(line, "\n"), " ")
		c := strings.Split(text, "|")
		ok := true
		switch kind {
		case "pkg":
			if ok = len(c) == 4 && pkg.MatchString(c[0]) && pkgVersion.MatchString(c[1]) && pkg.MatchString(c[2]); !ok {
				break
			}
			binaries = append(binaries, binary{c[0], c[1], c[2]})
			if f, has := byVendor[c[2]]; has {
				i.addVendor(f, c[3])
			}
		case "loose":
			loose[text] = true
		case "new":
			if ok = pkg.MatchString(text); ok {
				l.Added = append(l.Added, text)
			}
		case "lists":
			l.Lists, _ = strconv.ParseInt(text, 10, 64)
		case "reboot":
			l.Reboot = true
			if text = strings.TrimSpace(text); short(text, 1000) {
				l.Reason = msg.Text(text)
			}
		case "kernels":
			if ok = pkgVersion.MatchString(text); ok {
				l.Kernels = append(l.Kernels, text)
			}
		case "kernel":
			if ok = len(c) == 3 && kernel.MatchString(c[0]) && pkg.MatchString(c[1]) && pkgVersion.MatchString(c[2]); ok {
				l.Kernel = &model.Kernel{Runs: c[0], Source: kernelSignature.ReplaceAllString(c[1], "linux"), Version: c[2]}
			}
		case "auto":
			l.Auto = true
		}
		if !ok {
			unclear++
		}
	}
	for _, b := range binaries {
		// What apt no longer offers goes apart: updating the system does not fix it.
		if loose[b.name] {
			s, has := l.Loose[b.source]
			if !has || ver.CompareDpkg(b.version, s.Version) < 0 {
				s.Version = b.version
			}
			s.Binaries = append(s.Binaries, b.name)
			l.Loose[b.source] = s
		} else if v, has := l.Packages[b.source]; !has || ver.CompareDpkg(b.version, v) < 0 {
			l.Packages[b.source] = b.version
		}
	}
	if unclear > 0 {
		i.notify(msg.T("{n} line of the package list is not clear: something may be missing|{n} lines of the package list are not clear: something may be missing", "n", unclear))
	}
	if len(l.Packages)+len(l.Loose) == 0 {
		i.notify(msg.T("The list of packages is empty"))
		return
	}
	i.Place = l
	i.Scopes = append(i.Scopes, ScopeSystem)
	if unclear == 0 {
		i.Scopes = append(i.Scopes, ScopePackages)
	}
}

func (i *Report) addVendor(f [2]string, raw string) {
	if i.has(f[0]) {
		return
	}
	if _, rest, has := strings.Cut(raw, ":"); has {
		raw = rest // dpkg epoch
	}
	i.Products = append(i.Products, Product{Origin: f[0], Name: f[1], Version: versionIn.FindString(raw), Active: true})
}
