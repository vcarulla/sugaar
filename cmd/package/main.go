// Command package builds the installers, with the add-ons chosen. They are not signed.
//
//	go run ./cmd/package                    builds them for every system
//	go run ./cmd/package -here              builds it for this computer and installs it
package main

import (
	"archive/tar"
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/vcarulla/sugaar/internal/setup"
	"github.com/vcarulla/sugaar/internal/version"
)

//go:embed open-on-mac.html
var openOnMac []byte

const (
	none = "none"
	all  = "all"
)

// The two programs, by their folder in cmd.
const (
	whole = "sugaar"
	agent = "sugaar-agent" // for the other hosts
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}

func run() error {
	number := flag.String("version", version.Program, "version of the program")
	chosen := flag.String("addons", all, "add-ons to include, separated by commas, «all» or «none»")
	systems := flag.String("systems", "darwin,linux,windows", "systems to build for")
	official := flag.Bool("official", false, "the ones published in the project: they can update themselves")
	here := flag.Bool("here", false, "build it only for this computer and install it")
	out := flag.String("out", "dist", "folder for the installers")
	flag.Parse()
	if !regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$`).MatchString(*number) {
		return fmt.Errorf("the version «%s» does not look like 1.2.3", *number)
	}
	if *official && *number != version.Program {
		return fmt.Errorf("the code says %s, in internal/version, and not %s", version.Program, *number)
	}
	available, err := listAddons("addons")
	if err != nil {
		return err
	}
	tags, err := choose(*chosen, available)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "sugaar-package-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	b := builder{version: *number, tags: without(available, tags), official: *official, work: work, out: *out}
	fmt.Println("Add-ons:", cmp.Or(strings.Join(tags, ", "), none))
	if *here {
		program, err := b.build(whole, runtime.GOOS, runtime.GOARCH)
		if err != nil {
			return err
		}
		return command(program, "install")
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	for system := range strings.SplitSeq(*systems, ",") {
		make, has := map[string]func() error{"darwin": b.mac, "linux": b.linux, "windows": b.windows}[system]
		if !has {
			return fmt.Errorf("unknown system: %s", system)
		}
		if err := make(); err != nil {
			return fmt.Errorf("%s: %w", system, err)
		}
	}
	return b.sums()
}

// listAddons reads which ones there are: each has a file with_<id>.go.
func listAddons(folder string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(folder, "with_*.go"))
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(folder); err != nil {
		return nil, errors.New("run it from the folder of the project")
	}
	var ids []string
	for _, f := range files {
		ids = append(ids, strings.TrimSuffix(strings.TrimPrefix(filepath.Base(f), "with_"), ".go"))
	}
	return ids, nil
}

func choose(text string, available []string) (ids []string, err error) {
	switch text {
	case none, "":
		return nil, nil
	case all:
		return available, nil
	}
	for id := range strings.SplitSeq(text, ",") {
		id = strings.TrimSpace(id)
		if !slices.Contains(available, id) {
			return nil, fmt.Errorf("there is no add-on «%s». There are: %s", id, strings.Join(available, ", "))
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// without gives the tags that leave out the add-ons that were not chosen.
func without(available, chosen []string) []string {
	tags := []string{}
	for _, id := range available {
		if !slices.Contains(chosen, id) {
			tags = append(tags, "without_"+id)
		}
	}
	return tags
}

type builder struct {
	official  bool
	version   string
	tags      []string
	work, out string
	made      []string
}

func command(name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr, c.Stdin = os.Stdout, os.Stderr, os.Stdin
	return c.Run()
}

// build compiles without C, except for macOS, so that any system can do it for the others.
func (b *builder) build(program, system, chip string) (string, error) {
	target := filepath.Join(b.work, system+"-"+chip, program)
	if system == "windows" {
		target += ".exe"
	}
	values := "-s -w -X main.version=" + b.version
	if b.official {
		values += " -X main.official=yes"
	}
	c := exec.Command("go", "build", "-trimpath", "-tags", strings.Join(b.tags, ","), "-ldflags", values, "-o", target, "./cmd/"+program)
	c.Env = append(os.Environ(), "GOOS="+system, "GOARCH="+chip, "CGO_ENABLED=0")
	if program == whole && system == "darwin" && runtime.GOOS == "darwin" {
		// The icon of the menu bar needs Apple's compiler.
		if exec.Command("/usr/bin/xcrun", "--find", "clang").Run() == nil {
			arch := map[string]string{"amd64": "x86_64", "arm64": "arm64"}[chip]
			c.Env = append(c.Env, "CGO_ENABLED=1", "CC=/usr/bin/clang -arch "+arch, "MACOSX_DEPLOYMENT_TARGET=12.0")
		} else {
			fmt.Println("  without the icon in the menu bar: it needs «xcode-select --install»")
		}
	}
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return target, c.Run()
}

// place is where a published file goes. It is noted down for the list of fingerprints.
func (b *builder) place(name string) string {
	b.made = append(b.made, name)
	fmt.Println("  " + filepath.Join(b.out, name))
	return filepath.Join(b.out, name)
}

// each builds both programs for the two chips of a system, and leaves them as leave says.
func (b *builder) each(system string, leave func(program, to string) error) error {
	for _, chip := range []string{"amd64", "arm64"} {
		for program, name := range map[string]string{whole: setup.Installer(b.version, system, chip), agent: setup.AgentFile(system, chip)} {
			p, err := b.build(program, system, chip)
			if err != nil {
				return err
			}
			if err := leave(p, b.place(name)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *builder) windows() error { return b.each("windows", copyFile) }

func (b *builder) linux() error { return b.each("linux", pack) }

// both makes a program of macOS for the two chips.
func (b *builder) both(program string) (string, error) {
	out := filepath.Join(b.work, program)
	args := []string{"-create", "-output", out}
	for _, chip := range []string{"amd64", "arm64"} {
		p, err := b.build(program, "darwin", chip)
		if err != nil {
			return "", err
		}
		args = append(args, p)
	}
	return out, command("/usr/bin/lipo", args...)
}

// mac makes a disk image with the program, and packs the agent. Its tools only exist on a Mac.
func (b *builder) mac() error {
	if runtime.GOOS != "darwin" {
		fmt.Println("  the one for macOS can only be made on a Mac: skipped")
		return nil
	}
	small, err := b.both(agent)
	if err != nil {
		return err
	}
	if err := errors.Join(sign(small), pack(small, b.place(setup.AgentFile("darwin", "")))); err != nil {
		return err
	}
	program, err := b.both(whole)
	if err != nil {
		return err
	}
	disk := filepath.Join(b.work, "disk")
	app := filepath.Join(disk, "Sugaar.app")
	if err := setup.Bundle(app, program, b.version); err != nil {
		return err
	}
	// macOS does not let an unsigned program start, so it cannot explain by itself how to allow it.
	return errors.Join(os.WriteFile(filepath.Join(disk, "READ FIRST - LEER PRIMERO.html"), openOnMac, 0o644),
		sign(app),
		os.Symlink("/Applications", filepath.Join(disk, "Applications")),
		command("/usr/bin/hdiutil", "create", "-quiet", "-ov", "-volname", "Sugaar", "-srcfolder", disk, "-format", "UDZO", b.place(setup.Installer(b.version, "darwin", ""))))
}

// sign without an author, which is the least a Mac asks for.
func sign(path string) error { return command("/usr/bin/codesign", "--force", "--sign", "-", path) }

func copyFile(from, to string) error {
	b, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return os.WriteFile(to, b, 0o755)
}

func pack(program, to string) error {
	b, err := os.ReadFile(program)
	if err != nil {
		return err
	}
	f, err := os.Create(to)
	if err != nil {
		return err
	}
	z := gzip.NewWriter(f)
	t := tar.NewWriter(z)
	err = t.WriteHeader(&tar.Header{Name: filepath.Base(program), Mode: 0o755, Size: int64(len(b))})
	if err == nil {
		_, err = t.Write(b)
	}
	return errors.Join(err, t.Close(), z.Close(), f.Close())
}

// sums lets whoever downloads one check that it arrived complete.
func (b *builder) sums() error {
	var s strings.Builder
	for _, name := range b.made {
		x, err := os.ReadFile(filepath.Join(b.out, name))
		if err != nil {
			return err
		}
		fmt.Fprintf(&s, "%x  %s\n", sha256.Sum256(x), name)
	}
	return os.WriteFile(filepath.Join(b.out, "SHA256SUMS"), []byte(s.String()), 0o644)
}
