package report

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/vcarulla/sugaar/internal/msg"
)

func (i *Report) read(context.Context) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return msg.E("Could not read the Windows version: {err}", "err", err)
	}
	defer k.Close()
	text := func(n string) string { s, _, _ := k.GetStringValue(n); return s }
	r := winRegistry{Build: text("CurrentBuildNumber"), Edition: text("EditionID"), Kind: text("InstallationType"), Show: text("DisplayVersion")}
	if r.UBR, _, err = k.GetIntegerValue("UBR"); err != nil {
		return msg.E("Could not read the Windows patch level: {err}", "err", err)
	}
	for _, path := range []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`,
	} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
			k.Close()
			r.Reboot = true
		}
	}
	i.windows(r)
	i.installedHere()
	return nil
}

const (
	uninstall = `Software\Microsoft\Windows\CurrentVersion\Uninstall`
	profiles  = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
	maxKeys   = 5000 // each person can write their own list
	maxText   = 1024 // bytes of each value
)

// person is the account of someone, local or of a company, and not of a service.
var person = regexp.MustCompile(`^S-1-(5-21|12-1)(-\d+)+$`)

// UninstallOf is where the programs of an account are, inside HKEY_USERS.
func UninstallOf(account string) string { return account + `\` + uninstall }

// Accounts are the ones of people. Windows only has at hand the list of those who are signed in.
func Accounts() (signedIn, away []string, err error) {
	names := func(root registry.Key, path string) ([]string, error) {
		k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
		if err != nil {
			return nil, err
		}
		defer k.Close()
		xs, err := k.ReadSubKeyNames(-1)
		return slices.DeleteFunc(xs, func(s string) bool { return !person.MatchString(s) }), err
	}
	signedIn, err1 := names(registry.USERS, "")
	away, err2 := names(registry.LOCAL_MACHINE, profiles)
	away = slices.DeleteFunc(away, func(s string) bool { return slices.Contains(signedIn, s) })
	return signedIn, away, errors.Join(err1, err2)
}

// installedHere reads the lists that Windows shows in its settings.
func (i *Report) installedHere() {
	xs, complete := readInstalled(registry.LOCAL_MACHINE, uninstall, registry.WOW64_64KEY, "")
	more, err := readInstalled(registry.LOCAL_MACHINE, uninstall, registry.WOW64_32KEY, "")
	xs = append(xs, more...)
	complete = errors.Join(complete, err)
	if !i.accounts && !asService() {
		own, err := readInstalled(registry.CURRENT_USER, uninstall, 0, ownProgram)
		i.installedPrograms(append(xs, own...), complete == nil, err == nil)
		return
	}
	signedIn, away, err := Accounts()
	if !i.accounts {
		if len(signedIn)+len(away) > 0 {
			i.Notify(msg.T("The programs that each person installed only for them are not checked. To include them, install the agent again with --user-programs."))
		}
		i.installedPrograms(xs, complete == nil, false)
		return
	}
	closed := 0
	for _, a := range signedIn {
		own, err := readInstalled(registry.USERS, UninstallOf(a), 0, a)
		if err != nil {
			closed++
		}
		xs = append(xs, own...)
	}
	if closed > 0 {
		i.Notify(msg.T("The programs of {n} account could not be read. Install the agent again with --user-programs while it is signed in.|The programs of {n} accounts could not be read. Install the agent again with --user-programs while they are signed in.", "n", closed))
	}
	if len(away) > 0 {
		i.Notify(msg.T("{n} account is not signed in: the programs only it has stay as they were last seen, if they ever were.|{n} accounts are not signed in: the programs only they have stay as they were last seen, if they ever were.", "n", len(away)))
	}
	i.installedPrograms(xs, complete == nil, err == nil && closed+len(away) == 0)
}

// asService: the agent has an account of its own, where nobody installs anything.
func asService() bool {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && u.User.Sid.IsWellKnown(windows.WinLocalServiceSid)
}

// readInstalled reads a list. With an error it may be missing some.
func readInstalled(root registry.Key, path string, view uint32, user string) (xs []installed, err error) {
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|view)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(maxKeys)
	if errors.Is(err, io.EOF) { // fewer than that
		err = nil
	} else if err == nil && len(names) == maxKeys {
		err = errors.New("too many")
	}
	for _, n := range names {
		s, e := registry.OpenKey(k, n, registry.QUERY_VALUE|view)
		if e != nil {
			if !errors.Is(e, registry.ErrNotExist) { // uninstalled just now
				err = errors.Join(err, e)
			}
			continue
		}
		text := func(n string) string { return shortText(s, n) }
		hidden, _, _ := s.GetIntegerValue("SystemComponent")
		if hidden != 1 && text("ParentKeyName") == "" { // parts of others, which are not shown either
			xs = append(xs, installed{Key: n, Name: text("DisplayName"), Version: text("DisplayVersion"), Publisher: text("Publisher"), URL: text("URLInfoAbout"), User: user})
		}
		s.Close()
	}
	return xs, err
}

// shortText reads a text, or nothing if it is longer than any name would be. Windows allows text that is not
// valid: it is repaired, or the server would reject the whole report.
func shortText(k registry.Key, name string) string {
	b := make([]byte, maxText)
	n, kind, err := k.GetValue(name, b)
	if err != nil || kind != registry.SZ && kind != registry.EXPAND_SZ || n > len(b) {
		return ""
	}
	u := make([]uint16, n/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return strings.ToValidUTF8(windows.UTF16ToString(u), "\uFFFD")
}
