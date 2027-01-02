package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/vcarulla/sugaar/internal/msg"
	"github.com/vcarulla/sugaar/internal/setup"
	"github.com/vcarulla/sugaar/internal/terminal"
	"github.com/vcarulla/sugaar/internal/tray"
	"github.com/vcarulla/sugaar/internal/vault"
	"github.com/vcarulla/sugaar/internal/web"
)

// launchedKey tells the program that nobody is looking at its terminal.
const launchedKey = "SUGAAR_LAUNCHED"

// reopenKey tells the program that it takes the place of one that is closing.
const reopenKey = "SUGAAR_REOPEN"

// sameOptions are the ones to open Sugaar again like this.
func sameOptions(dir string, port int, file string, noUpdate bool) ([]string, error) {
	options := []string{"--data", dir, "--port", strconv.Itoa(port)}
	if file != "" {
		full, err := filepath.Abs(file)
		if err != nil {
			return nil, err
		}
		options = append(options, "--key-file", full)
	}
	if noUpdate {
		options = append(options, "--no-update")
	}
	return options, nil
}

// reopen starts the installed program, which waits for this one to close. The page is already open.
func reopen(dir string, port int, file string, noUpdate bool) error {
	options, err := sameOptions(dir, port, file, noUpdate)
	if err != nil {
		return err
	}
	c, err := another(reopenKey, append(options, "--no-open", "open")...)
	if err != nil {
		return err
	}
	return c.Start()
}

// another prepares this same program to go on after this one. why tells it what it was opened for.
func another(why string, options ...string) (*exec.Cmd, error) {
	own, err := os.Executable()
	if err != nil {
		return nil, err
	}
	c := setup.Detached(own, options...)
	c.Env = setup.Environment(why+"=1", "SUGAAR_LANG="+terminal.Chosen())
	return c, nil
}

// waitClosed waits until the port is free, for half a minute at most.
func waitClosed(ctx context.Context, dir string, port int) {
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end) && ctx.Err() == nil; time.Sleep(100 * time.Millisecond) {
		if web.Alive(ctx, dir, port) {
			continue
		}
		if l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err == nil {
			l.Close()
			return
		}
	}
}

// fromIcon: someone opened the application, not a command. The installer for Windows is the same program with
// another name, and installs itself.
func fromIcon() (command string) {
	if len(os.Args) > 1 {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(filepath.Base(os.Args[0])), "sugaar-setup") {
		return "install"
	}
	if setup.Application() != "" && !term.IsTerminal(int(os.Stdin.Fd())) {
		return "open"
	}
	return ""
}

func localAddress(port int) string { return "http://127.0.0.1:" + strconv.Itoa(port) + "/" }

// firstTime is the private file that leads to creating the first user: only whoever can read it can do it.
// On Linux it is in the personal folder, because many browsers cannot read the hidden ones.
func firstTime(dir string) string {
	if h, err := os.UserHomeDir(); err == nil && runtime.GOOS == "linux" {
		return filepath.Join(h, "sugaar-first-time.html")
	}
	return filepath.Join(dir, "first-time.html")
}

// leaveFirstTime writes it until the first user exists or the program ends.
func leaveFirstTime(ctx context.Context, dir string, s *web.Server) (remove func(), err error) {
	path := firstTime(dir)
	_ = os.Remove(path) // one from before has an old code
	address := s.Address()
	if !strings.Contains(address, "#") {
		return func() {}, nil
	}
	remove = func() { _ = os.Remove(path) }
	f, err := vault.CreatePrivate(path)
	if err != nil {
		return func() {}, err
	}
	if err := errors.Join(redirectTo(f, address), f.Close()); err != nil {
		return remove, err
	}
	go func() {
		for strings.Contains(s.Address(), "#") {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
		remove()
	}()
	return remove, nil
}

// launch leaves Sugaar running without a terminal, unless it already is, and shows it.
func launch(ctx context.Context, dir string, port int, quiet bool, options []string) error {
	show := func() error {
		if quiet {
			return nil
		}
		if first := firstTime(dir); exists(first) {
			return open(first)
		}
		return open(localAddress(port))
	}
	if web.Alive(ctx, dir, port) {
		return show()
	}
	if err := vault.CreateFolder(dir); err != nil {
		return err
	}
	c, err := another(launchedKey, append(options, "--no-open")...)
	if err != nil {
		return err
	}
	// Without a terminal, what goes wrong has to be read somewhere.
	note := filepath.Join(dir, "last-error.txt")
	f, err := os.OpenFile(note, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	c.Stderr = f
	if err := c.Start(); err != nil {
		return err
	}
	ended := make(chan error, 1)
	go func() { ended <- c.Wait() }()
	for limit := time.After(time.Minute); !web.Alive(ctx, dir, port); {
		select {
		case <-ended:
			if !quiet {
				_ = open(note)
			}
			return msg.E("Sugaar could not be opened. The reason is in {file}", "file", note)
		case <-limit:
			return msg.E("Sugaar is taking too long to open. Try again in a moment.")
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return show()
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func install(ctx context.Context, dir string, port int) error {
	place, err := setup.Install(version)
	if err != nil {
		return err
	}
	terminal.Say(msg.T("Sugaar was installed in {place}", "place", place))
	if web.Alive(ctx, dir, port) {
		terminal.Say(msg.T("It is open right now: close it and open it again to use this version."))
		return nil
	}
	terminal.Say(msg.T("Open it from its icon, like any other application."))
	return nil
}

func uninstall(ctx context.Context, dir string, port int) error {
	if web.Alive(ctx, dir, port) {
		return msg.E("Sugaar is open. Close it first, from the menu with your name.")
	}
	if err := setup.Uninstall(); err != nil {
		return err
	}
	terminal.Say(msg.T("Sugaar was uninstalled. Your data is still in {folder}: delete that folder if you do not want it any more.", "folder", dir))
	return nil
}

// pause keeps the window of the installer open until its reader is done.
func pause() {
	fmt.Print("\n", msg.T("Press Enter to close.").In(terminal.Lookup()))
	_, _ = fmt.Scanln()
}

// serveWithIcon leaves an icon next to the clock while Sugaar goes on without a terminal.
func serveWithIcon(ctx context.Context, quit func(), dir string, port int, s *web.Server) error {
	done, failure := make(chan struct{}), error(nil)
	go func() {
		defer close(done)
		failure = s.Serve(ctx)
	}()
	show := func(section string) func() {
		return func() {
			target := localAddress(port) + section
			if first := firstTime(dir); exists(first) {
				target = first
			}
			if err := open(target); err != nil {
				fmt.Fprintln(os.Stderr, "ERROR:", err)
			}
		}
	}
	look := terminal.Lookup()
	tray.Icon{
		Tooltip: msg.T("Sugaar {version} is open", "version", version).In(look),
		Open:    show(""),
		Items: []tray.Item{
			{Text: msg.T("Open Sugaar").In(look), Do: show("")},
			{Text: msg.T("Vulnerabilities").In(look), Do: show("#vulnerabilities")},
			{Text: msg.T("Sugaar settings").In(look), Do: show("#settings")},
			{Text: msg.T("About Sugaar").In(look), Do: show("#about")},
			{},
			{Text: msg.T("Close Sugaar").In(look), Do: quit},
		},
		Leave: func() {
			quit()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
			}
		},
	}.Show(done)
	return failure
}
