package report

import (
	"archive/tar"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/vcarulla/sugaar/internal/catalog"
	"github.com/vcarulla/sugaar/internal/msg"
)

const dockerSocket = "/var/run/docker.sock"

// docker talks to the engine's API, and only with GET: it runs nothing inside the containers.
type docker struct{ c http.Client }

var errMissing = errors.New("the Docker engine did not find it")

func newDocker(socket string) docker {
	return docker{http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}}}
}

func (d docker) ask(ctx context.Context, path string, read func(io.Reader) error) error {
	p, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return err
	}
	r, err := d.c.Do(p)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode == http.StatusNotFound {
		return errMissing
	}
	if r.StatusCode != http.StatusOK {
		return fmt.Errorf("the Docker engine answered %s", r.Status)
	}
	return read(io.LimitReader(r.Body, 64<<20))
}

func (d docker) json(ctx context.Context, path string, x any) error {
	return d.ask(ctx, path, func(r io.Reader) error { return json.NewDecoder(r).Decode(x) })
}

type container struct {
	ID      string `json:"Id"`
	Names   []string
	Image   string
	ImageID string
	State   string
}

type image struct {
	RepoTags []string
	Config   struct {
		Env    []string
		Labels map[string]string
	}
}

func (i *Report) docker(ctx context.Context, d docker) {
	defer d.c.CloseIdleConnections() // the agent keeps running: each report would leave one open
	var engine struct{ Version string }
	err := d.json(ctx, "/version", &engine)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return // no Docker
	case errors.Is(err, fs.ErrPermission):
		i.Notify(msg.T("There is Docker, but the agent has no permission to read it: install the agent with --docker"))
		return
	case err != nil:
		i.Notify(msg.T("Docker did not answer"))
		return
	}
	if !i.has("docker") {
		i.Products = append(i.Products, Product{Origin: "docker", Name: "docker", Version: versionIn.FindString(engine.Version), Active: true})
	}
	var cs []container
	if err := d.json(ctx, "/containers/json?all=1", &cs); err != nil {
		i.Notify(msg.T("Could not read the list of containers"))
		return
	}
	complete := true
	// Running ones first: if another version is stopped, it does not count.
	slices.SortFunc(cs, func(a, b container) int {
		return cmp.Or(cmp.Compare(order(a), order(b)), strings.Compare(nameOf(a), nameOf(b)))
	})
	seen := map[string]string{}
	for _, c := range cs {
		var img image
		if err := d.json(ctx, "/images/"+url.PathEscape(c.ImageID)+"/json", &img); err != nil && !errors.Is(err, errMissing) { // the image of an old container may be gone
			complete = false
			continue
		}
		ref := c.Image
		if strings.HasPrefix(ref, "sha256:") && len(img.RepoTags) > 0 {
			ref = img.RepoTags[0] // the tag already points to another image
		}
		r, tag := split(ref)
		product, active := catalog.ByImage(r), c.State == "running"
		p := Product{Origin: "docker/" + r, Name: product, Version: imageVersion(product, tag, img), Active: active}
		if v, has := seen[p.Origin]; has {
			if v == p.Version || !active {
				continue // they share an image: they are updated together
			}
			p.Origin += "#" + nameOf(c)
		}
		if _, has := seen[p.Origin]; has || !origin.MatchString(p.Origin) {
			continue
		}
		seen[p.Origin] = p.Version
		p.Base, p.BaseVer = d.base(ctx, c.ID)
		i.Products = append(i.Products, p)
	}
	if complete {
		i.Scopes = append(i.Scopes, ScopeDocker)
	} else {
		i.Notify(msg.T("Some Docker images could not be read"))
	}
}

func order(c container) int {
	if c.State == "running" {
		return 0
	}
	return 1
}

func nameOf(c container) string {
	if len(c.Names) == 0 {
		return c.ID[:min(12, len(c.ID))]
	}
	return strings.TrimPrefix(c.Names[0], "/")
}

var official = regexp.MustCompile(`^(docker\.io/|index\.docker\.io/)?(library/)?`)

// split docker.io/valkey/valkey:8.1-alpine@sha256:… into valkey/valkey and 8.1-alpine.
func split(ref string) (repo, tag string) {
	ref, _, _ = strings.Cut(ref, "@")
	if n := strings.LastIndexByte(ref, ':'); n > strings.LastIndexByte(ref, '/') {
		ref, tag = ref[:n], ref[n+1:]
	}
	return official.ReplaceAllString(ref, ""), tag
}

var (
	variable     = regexp.MustCompile(`^(?:NGINX|PG|MONGO|REDIS|VALKEY|BIND9?|MYSQL|MARIADB)_(?:VERSION|DOWNLOAD_URL)=(.*)$`)
	threeNumbers = regexp.MustCompile(`^v?(\d+\.\d+\.\d+)(-|$)`)
	ociLabel     = "org.opencontainers.image.version"
	twoNumbers   = regexp.MustCompile(`^\d+\.\d+`)
)

func imageVersion(product, tag string, img image) string {
	if catalog.Of(product).Command == "" {
		return cmp.Or(versionIn.FindString(tag), versionIn.FindString(img.Config.Labels[ociLabel]))
	}
	// The tag of these images can be "8-alpine": the exact version is in their variables.
	for _, e := range img.Config.Env {
		if m := variable.FindStringSubmatch(e); m != nil {
			v := m[1]
			if n := strings.LastIndexByte(v, '/'); n >= 0 {
				v = v[n+1:]
			}
			if x := versionIn.FindString(v); x != "" {
				return x
			}
		}
	}
	if m := threeNumbers.FindStringSubmatch(tag); m != nil {
		return m[1]
	}
	if product == "postgresql" {
		return twoNumbers.FindString(tag) // its versions have two numbers
	}
	return ""
}

// base reads the container's os-release as a file, without running anything inside.
func (d docker) base(ctx context.Context, id string) (name, num string) {
	// The second one is usually a link to the first; old Alpine only has the second.
	for _, path := range []string{"/usr/lib/os-release", "/etc/os-release"} {
		var raw []byte
		err := d.ask(ctx, "/containers/"+url.PathEscape(id)+"/archive?path="+path, func(r io.Reader) error {
			t := tar.NewReader(r)
			h, err := t.Next()
			if err != nil || h.Typeflag != tar.TypeReg {
				return errors.New("not a file")
			}
			raw, err = io.ReadAll(io.LimitReader(t, 64<<10))
			return err
		})
		if err != nil {
			continue
		}
		if name, num, _ = readOSRelease(string(raw)); pkg.MatchString(name) && number.MatchString(num) {
			return name, num
		}
	}
	return "", ""
}
