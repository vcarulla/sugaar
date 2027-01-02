// Command sugaar: what to patch first.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"

	"golang.org/x/term"

	"github.com/vcarulla/sugaar"
	_ "github.com/vcarulla/sugaar/addons"
	"github.com/vcarulla/sugaar/internal/i18n"
	"github.com/vcarulla/sugaar/internal/model"
	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/setup"
	"github.com/vcarulla/sugaar/internal/vault"
	"github.com/vcarulla/sugaar/internal/web"
)

var (
	version  = "dev" // set by the build
	official string  // not empty in the published ones, which can update themselves
)

const langHelp = "language of the messages, such as en or es (default: the one of the system)"

type command struct {
	name string // what is typed
	what msg.M
}

type help struct {
	intro    []msg.M
	usage    msg.M
	commands []command
}

func (h help) print(fs *flag.FlagSet) {
	w := fs.Output()
	for _, m := range h.intro {
		sayTo(w, m)
	}
	fmt.Fprintln(w)
	sayTo(w, h.usage)
	fmt.Fprintln(w)
	look := i18n.In(chosen())
	for _, c := range h.commands {
		if c.name == "" {
			c.name = msg.T("(no command)").In(look)
		}
		fmt.Fprintf(w, "  %-20s %s\n", c.name, c.what.In(look))
	}
	fmt.Fprintln(w)
	sayTo(w, msg.T("Options:"))
	fs.PrintDefaults()
}

func mainHelp() help {
	return help{
		intro: []msg.M{msg.T("SUGAAR · Ekaitzaren aurretik (eu.) Before the storm."), msg.T("System for Unified Gathering and Analysis of Asset Risks.")},
		usage: msg.T("Usage: {command}", "command", "sugaar [options] [command]"),
		commands: []command{
			{"", msg.T("opens the interface in the browser")},
			{"open", msg.T("the same, without keeping this terminal busy")},
			{"install", msg.T("leaves it among your applications, with its icon")},
			{"uninstall", msg.T("removes it from your applications; the data stays")},
			{"update", msg.T("downloads the public lists that are out of date")},
			{"catalog load <file>", msg.T("adds custom products to this installation")},
			{"key show", msg.T("shows the recovery key of the database")},
			{"key load", msg.T("saves a recovery key on this computer")},
			{"agent", msg.T("reports the versions of this host (sugaar agent --help)")},
			{"version", msg.T("shows the version of this program")},
			{"licenses", msg.T("shows its license and those of its libraries")},
		},
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	icon := fromIcon()
	if icon != "" {
		os.Args = append(os.Args, icon)
	}
	err := run(ctx)
	failed := err != nil && !errors.Is(err, context.Canceled)
	if failed {
		fmt.Fprintln(os.Stderr, "ERROR:", inLanguage(err, i18n.In(chosen())))
	}
	if icon == "install" {
		pause()
	}
	if failed {
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	if len(os.Args) > 1 && os.Args[1] == "agent" {
		return runAgent(ctx, os.Args[2:])
	}
	folder := flag.String("data", "", "folder of the data")
	file := flag.String("key-file", os.Getenv("SUGAAR_KEY_FILE"),
		"keep the key in this file and not in the system's key store (servers without a desktop)")
	port := flag.Int("port", 8787, "local port")
	noOpen := flag.Bool("no-open", false, "do not open the browser")
	noUpdate := flag.Bool("no-update", false, "do not download the lists automatically")
	flag.StringVar(&language, "lang", "", langHelp)
	flag.Usage = func() { mainHelp().print(flag.CommandLine) }
	flag.Parse()
	typed := strings.Join(flag.Args(), " ")
	if typed == "licenses" {
		fmt.Print(sugaar.License, "\n", sugaar.Brand, "\n", sugaar.ThirdParty)
		return nil
	}
	if typed == "version" {
		fmt.Println("sugaar", version, runtime.GOOS+"/"+runtime.GOARCH, revision())
		return nil
	}
	if *folder == "" {
		var err error
		if *folder, err = vault.Folder(); err != nil {
			return err
		}
	}
	dir, err := filepath.Abs(*folder)
	if err != nil {
		return err
	}
	keys := vault.NewKeyring(dir, *file)

	switch {
	case typed == "install":
		return install(ctx, dir, *port)
	case typed == "uninstall":
		return uninstall(ctx, dir, *port)
	case typed == "open":
		options, err := sameOptions(dir, *port, *file, *noUpdate)
		if err != nil {
			return err
		}
		if os.Getenv(reopenKey) != "" {
			waitClosed(ctx, dir, *port)
		}
		return launch(ctx, dir, *port, *noOpen, options)
	case typed == "key show":
		return showKey(keys)
	case typed == "key load":
		return loadKey(keys)
	case typed == "", typed == "update",
		flag.NArg() == 3 && flag.Arg(0) == "catalog" && flag.Arg(1) == "load":
	default:
		flag.Usage()
		return msg.E("Unknown command: {command}", "command", typed)
	}

	b, err := vault.Open(ctx, dir, keys)
	if err != nil {
		return err
	}
	defer b.Close()
	if err := model.UseCatalog(ctx, b); err != nil {
		return err
	}
	switch flag.Arg(0) {
	case "catalog":
		raw, err := os.ReadFile(flag.Arg(2))
		if err != nil {
			return err
		}
		ns, err := model.LoadCatalog(ctx, b, raw)
		if err != nil {
			return err
		}
		list := strings.Join(ns, ", ")
		say(msg.T("Custom products: {list}.", "list", list))
		return vault.LogAction(ctx, b, "", msg.T("loaded custom products"), msg.Text(list))
	case "update":
		errs, err := web.UpdateAll(ctx, b, false, nil, say, func(int, int) {})
		if err == nil && len(errs) > 0 {
			err = msg.E("{n} source could not be downloaded|{n} sources could not be downloaded", "n", len(errs))
		}
		return err
	}
	ctx, quit := context.WithCancel(ctx)
	defer quit()
	s, err := web.New(ctx, b, *port)
	if err != nil {
		return err
	}
	s.OnQuit(quit)
	s.Program(version, revision())
	if official != "" && setup.Replaceable() {
		s.SelfUpdate(func() error { return reopen(dir, *port, *file, *noUpdate) })
	}
	forget, err := s.Recognizable(dir)
	if err != nil {
		return err
	}
	defer forget()
	if os.Getenv(launchedKey) != "" {
		remove, err := leaveFirstTime(ctx, dir, s)
		if err != nil {
			return err
		}
		defer remove()
	}
	webURL := s.Address()
	say(msg.Text("Sugaar " + about()))
	say(msg.T("Sugaar is open at {address}", "address", webURL))
	say(msg.T("Encrypted data in {folder}", "folder", dir))
	say(msg.T("Ctrl+C to close."))
	if !*noOpen {
		target, remove, err := withoutCode(dir, webURL)
		defer remove()
		if err == nil {
			err = open(target)
		}
		if err != nil {
			say(msg.T("Could not open the browser: go to the address above."))
		}
	}
	s.ResumeNetwork(ctx)
	go s.RenewIdentity(ctx)
	go s.RunAddons(ctx)
	if *noUpdate {
		s.NoUpdate()
	} else {
		go s.KeepUpToDate(ctx)
	}
	if os.Getenv(launchedKey) != "" {
		return serveWithIcon(ctx, quit, dir, *port, s)
	}
	return s.Serve(ctx)
}

// withoutCode returns what to open without leaving the setup code in the arguments of a process, which
// other users of the computer can see: it goes in a private file that redirects.
func withoutCode(folder, webURL string) (target string, remove func(), err error) {
	remove = func() {}
	public, code, _ := strings.Cut(webURL, "#")
	// On Linux many browsers cannot read that folder: the page asks for the address in the terminal.
	if code == "" || runtime.GOOS == "linux" {
		return public, remove, nil
	}
	f, err := vault.CreatePrivate(filepath.Join(folder, "open-"+rand.Text()+".html"))
	if err != nil {
		return "", remove, err
	}
	remove = func() { os.Remove(f.Name()) }
	return f.Name(), remove, errors.Join(redirectTo(f, webURL), f.Close())
}

func redirectTo(w io.Writer, webURL string) error {
	_, err := fmt.Fprintf(w, `<!DOCTYPE html><meta charset="utf-8"><meta name="referrer" content="no-referrer"><meta http-equiv="refresh" content="0;url=%s"><title>sugaar</title>`, webURL)
	return err
}

func open(target string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("/usr/bin/open", target).Start()
	case "windows":
		return exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "rundll32.exe"), "url.dll,FileProtocolHandler", target).Start()
	}
	return exec.Command("xdg-open", target).Start()
}

func showKey(keys vault.Keyring) error {
	if !term.IsTerminal(int(os.Stdout.Fd())) {
		return msg.E("The key is only shown in a terminal, so that it does not end up in a file by mistake")
	}
	k, err := keys.Read()
	if err != nil {
		return err
	}
	say(msg.T("This key opens the database. Keep it outside this computer, in a password manager:"))
	fmt.Println()
	fmt.Println(k)
	return nil
}

func loadKey(keys vault.Keyring) error {
	k, err := askSecret(msg.T("Recovery key (it is not shown when you type it):"))
	if err != nil {
		return err
	}
	if err := keys.Save(strings.ToLower(k)); err != nil {
		return err
	}
	say(msg.T("Key saved."))
	return nil
}

// askSecret reads it without showing it, or from the input if there is no terminal.
func askSecret(prompt msg.M) (string, error) {
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		fmt.Print(prompt.In(i18n.In(chosen())), " ")
		b, err := term.ReadPassword(fd)
		fmt.Println()
		return strings.TrimSpace(string(b)), err
	}
	l, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && l == "" {
		return "", err
	}
	return strings.TrimSpace(l), nil
}

// about is the version and, if it is known, the commit it was built from.
func about() string {
	if r := revision(); r != "" {
		return version + " (" + r + ")"
	}
	return version
}

func revision() string {
	if i, ok := debug.ReadBuildInfo(); ok {
		for _, s := range i.Settings {
			if s.Key == "vcs.revision" {
				return s.Value[:min(len(s.Value), 12)]
			}
		}
	}
	return ""
}
