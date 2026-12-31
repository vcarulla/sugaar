package report

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/msg"
)

func TestSplit(t *testing.T) {
	for ref, want := range map[string][2]string{
		"docker.io/valkey/valkey:8.1-alpine@sha256:ab": {"valkey/valkey", "8.1-alpine"},
		"redis": {"redis", ""}, "library/nginx:1": {"nginx", "1"},
		"registry.local:5000/grafana/grafana": {"registry.local:5000/grafana/grafana", ""},
	} {
		if r, e := split(ref); r != want[0] || e != want[1] {
			t.Error(ref, r, e)
		}
	}
}

func TestImageVersion(t *testing.T) {
	for _, c := range []struct {
		product, tag, env, label, want string
	}{
		{"nginx", "alpine", "NGINX_VERSION=1.29.4", "", "1.29.4"},
		{"redis", "8-alpine", "REDIS_DOWNLOAD_URL=https://github.com/redis/redis/archive/refs/tags/8.2.3.tar.gz", "", "8.2.3"},
		{"postgresql", "17.2-alpine", "PG_MAJOR=17", "", "17.2"},
		{"postgresql", "17", "PG_VERSION=17.7-3.pgdg13+1", "", "17.7"},
		{"bind", "9.18-22.04_beta", "", "22.04", ""}, // the tag mixes in the Ubuntu version
		{"grafana", "latest", "", "12.0.0", "12.0.0"},
		{"traefik", "v3.8.3", "", "", "3.8.3"},
	} {
		img := image{}
		img.Config.Env, img.Config.Labels = []string{c.env}, map[string]string{ociLabel: c.label}
		if v := imageVersion(c.product, c.tag, img); v != c.want {
			t.Errorf("%+v: %q", c, v)
		}
	}
}

func TestWindows(t *testing.T) {
	for _, c := range []struct {
		r                   winRegistry
		distro, name, cycle string
	}{
		{winRegistry{Build: "26100", Edition: "Professional", Kind: "Client", Show: "24H2", UBR: 9974}, "windows", "Windows 11 Professional 24H2", "11-24h2-w"},
		{winRegistry{Build: "26100", Edition: "Enterprise", Kind: "Client", Show: "24H2"}, "windows", "Windows 11 Enterprise 24H2", "11-24h2-e"},
		{winRegistry{Build: "26100", Edition: "EnterpriseS", Kind: "Client", Show: "24H2"}, "windows", "Windows 11 EnterpriseS 24H2", ""},
		{winRegistry{Build: "19045", Edition: "Core", Kind: "Client", Show: "22H2"}, "windows", "Windows 10 Core 22H2", "10-22h2"},
		{winRegistry{Build: "26100", Edition: "ServerStandard", Kind: "Server Core"}, "windows-server", "Windows Server 2025 Standard", "2025"},
	} {
		i := &Report{Schema: Schema}
		i.windows(c.r)
		if err := i.Validate(); err != nil || i.Place.Distro != c.distro || i.Place.Name != c.name || i.Place.Cycle != c.cycle {
			t.Errorf("%+v %v", i.Place, err)
		}
	}
	i := &Report{Schema: Schema}
	i.windows(winRegistry{Build: "7601"})
	if i.Place != nil || len(i.Notices) != 1 {
		t.Error("Windows 7")
	}
}

func TestDpkg(t *testing.T) {
	i := &Report{Schema: Schema}
	i.dpkg("debian", "13", "Debian 13", `pkg openssl|3.5.1-1|libssl3|3.5.1-1
pkg openssl|3.5.0-1|openssl|3.5.0-1
pkg old|1.0|old|1.0
pkg docker-ce|5:29.1.3-1~debian|docker-ce|5:29.1.3-1~debian
pkg odd;rm|1|x|1
loose old
new openssl
kernel 6.12.1-amd64|linux-signed-amd64|6.12.1-1
reboot libc6 
lists 1700000000
auto
end
`)
	if err := i.Validate(); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(i)
	want := `{"schema":1,"agent":"","platform":"","place":{"distro":"debian","version":"13","origin":"","seen":"","packages":{"docker-ce":"5:29.1.3-1~debian","openssl":"3.5.0-1"},"loose":{"old":{"version":"1.0","binaries":["old"]}},"added":["openssl"],"kernel":{"runs":"6.12.1-amd64","source":"linux","version":"6.12.1-1"},"kernels":[],"reboot":true,"reason":"libc6","auto":true,"lists":1700000000,"name":"Debian 13","cycle":""},"products":[{"origin":"docker","name":"docker","version":"29.1.3","active":true,"base":"","base_ver":""}],"scopes":["os"],"notices":[{"id":"{n} line of the package list is not clear: something may be missing|{n} lines of the package list are not clear: something may be missing","args":{"n":1}}]}`
	if string(b) != want {
		t.Errorf("%s", b)
	}
}

// The script and the function that reads it must use the same words.
func TestDpkgWords(t *testing.T) {
	for _, w := range []string{"/pkg /p", "/kernels /p", "/kernel $", "|loose ", "|new ", `"reboot $`, `"lists $`, "echo auto", "\necho end\n"} {
		if !strings.Contains(dpkgScript, w) {
			t.Error(w)
		}
	}
}

func TestNoticesFromOutside(t *testing.T) {
	many := map[string]any{}
	for n := range maxArgs + 1 {
		many[string(rune('a'+n))] = "x"
	}
	for name, c := range map[string]struct {
		m  msg.M
		ok bool
	}{
		"plain":            {msg.Text("a"), true},
		"normal":           {msg.T("Could not read {name}, from Homebrew", "name", "x"), true},
		"inside":           {msg.T("{list}", "list", []msg.M{msg.T("a"), msg.Text("b")}), true},
		"line break":       {msg.Text("a\nb"), false},
		"long text":        {msg.Text(strings.Repeat("a", 501)), false},
		"long id":          {msg.T(strings.Repeat("a", 501)), false},
		"long argument":    {msg.T("{a}", "a", strings.Repeat("a", 501)), false},
		"control in list":  {msg.T("{a}", "a", []msg.M{msg.T("{b}", "b", "\x1b[31m")}), false},
		"many arguments":   {msg.M{ID: "x", Args: many}, false},
		"many inside":      {msg.T("{a}", "a", msg.M{ID: "x", Args: many}), false},
		"many texts":       {msg.T("{a}", "a", make([]msg.M, maxTexts)), false},
		"odd name":         {msg.M{ID: "x", Args: map[string]any{"a\nb": "x"}}, false},
		"formatting in id": {msg.T("<b>x</b>"), false},
	} {
		i := &Report{Schema: Schema, Notices: []msg.M{c.m}}
		if err := i.Validate(); (err == nil) != c.ok {
			t.Errorf("notice, %s: %v", name, err)
		}
		i = &Report{Schema: Schema}
		i.windows(winRegistry{Build: "26100"})
		i.Place.Reason = c.m
		if err := i.Validate(); (err == nil) != c.ok && !strings.HasPrefix(name, "long") { // its limit is higher
			t.Errorf("reason, %s: %v", name, err)
		}
	}
}

// With SUGAAR_DOCKER=<socket> it reads a real Docker.
func TestDockerReal(t *testing.T) {
	socket := os.Getenv("SUGAAR_DOCKER")
	if socket == "" {
		t.Skip("no Docker")
	}
	i := &Report{Schema: Schema}
	i.docker(t.Context(), newDocker(socket))
	b, _ := json.MarshalIndent(i, "", " ")
	t.Log(string(b), i.Validate())
}

func TestResolve(t *testing.T) {
	catalog.Add(map[string]catalog.Product{"mine": {Images: []string{"home/mine"}}, "redis": {Images: []string{"other/redis"}},
		"odd": {Images: []string{"home/odd"}, Command: "x"}})
	defer catalog.Add(nil)
	if !catalog.Of("mine").Own || catalog.Of("redis").Own || catalog.ByImage("other/redis") != "" {
		t.Error("a custom product must not override a general one")
	}
	i := Report{Products: []Product{{Origin: "docker/redis", Name: "redis", Version: "8.0"}, {Origin: "docker/home/mine#b", Version: "1.2", Active: true},
		{Origin: "docker/home/odd", Version: "3"}, {Origin: "docker/nobody/x", Version: "1", Active: true}, {Origin: "docker/nobody/stopped"}}}
	if err := i.Resolve(t.Context(), nil, nil); err != nil {
		t.Fatal(err)
	}
	s := ""
	for _, p := range i.Products {
		s += p.Name + "=" + p.Version + " "
	}
	if s != "redis=8.0 mine=1.2 odd= " || strings.Join(i.Uncatalogued, ",") != "nobody/x" {
		t.Error(s, i.Uncatalogued)
	}
}

func TestProgramVersion(t *testing.T) {
	for raw, want := range map[string]string{"7.1.5 (84650)": "7.1.5", "Gramps-6.0.8-1": "6.0.8", "7.1.2-38": "7.1.2-38", "3.8a": "3.8a",
		"PrusaSlicer PrusaSlicer-2.5.2+MacOS-x64": "2.5.2", "without": "", "": ""} {
		if v := cleanVersion(raw); v != want {
			t.Errorf("%q: %q", raw, v)
		}
	}
	if trim("a:fortinet:forticlient", "7.4.7.1928") != "7.4.7" || trim("a:microsoft:teams", "1.00.626463") != "1.6.00.26463" || trim("x", "1.2.3.4") != "1.2.3.4" {
		t.Error("trim")
	}
}
