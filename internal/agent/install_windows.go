package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/vcarulla/sugaar/internal/msg"
	copies "github.com/vcarulla/sugaar/internal/program"
)

const (
	service = "SugaarAgent"
	// Only the system, the administrators and the service account. Not inherited: in ProgramData any
	// user can read.
	permissions = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;LS)"
)

func Folder() string { return filepath.Join(os.Getenv("ProgramData"), "SugaarAgent") }

func installedProgram() string {
	return filepath.Join(os.Getenv("ProgramFiles"), "Sugaar", "sugaar-agent.exe")
}

// prepareFolder creates it already closed. If it exists, what is there is not trusted: ProgramData
// lets anyone create folders.
func prepareFolder(folder string) error {
	if err := os.RemoveAll(folder); err != nil {
		return err
	}
	return createClosed(folder, permissions)
}

// Prepare creates the folder for «join»: whoever creates it, the administrators and the system can read
// it. One that already exists is not used, because someone else may have created it.
func Prepare(folder string) error {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(folder), 0o700); err != nil {
		return err
	}
	err = createClosed(folder, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+u.User.Sid.String()+")")
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return msg.E("The folder {folder} already exists: delete it or choose another one with --state", "folder", folder)
	}
	return err
}

// createClosed fails if the folder exists, also if someone created it in between.
func createClosed(folder, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(folder)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return windows.CreateDirectory(path, sa)
}

func Install(ctx context.Context, code string, o Options) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return msg.E("To install, open the terminal as administrator")
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	// First everything that can fail, under other names: if the code is no good or there is no network,
	// the existing agent stays as it was.
	fresh := Folder() + ".new"
	if err := prepareFolder(fresh); err != nil {
		return err
	}
	defer os.RemoveAll(fresh)
	own, err := os.Executable()
	if err != nil {
		return err
	}
	target := installedProgram()
	replace := !same(own, target)
	if replace {
		defer os.Remove(target + ".new")
		if err := copies.Copy(own, target+".new", os.Rename); err != nil {
			return err
		}
	}
	if err := Join(ctx, fresh, code); err != nil {
		return err
	}
	if err := removeService(m); err != nil {
		return err
	}
	if replace {
		if err := insist(func() error { return os.Rename(target+".new", target) }); err != nil {
			return err
		}
	}
	if err := insist(func() error { return os.RemoveAll(Folder()) }); err != nil {
		return err
	}
	if err := os.Rename(fresh, Folder()); err != nil {
		return err
	}
	args := []string{"agent", "run"}
	if o.Accounts {
		args = append(args, "--user-programs")
	}
	var s *mgr.Service
	err = insist(func() (err error) {
		s, err = m.CreateService(service, target, mgr.Config{DisplayName: "Sugaar agent", StartType: mgr.StartAutomatic, DelayedAutoStart: true,
			Description: "Reports the installed versions to Sugaar. It can only be asked to do it now.", ServiceStartName: `NT AUTHORITY\LocalService`,
			SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED}, args...) // with a name of its own, for the permissions
		return err
	})
	if err != nil {
		return err
	}
	defer s.Close()
	allowed := allowAccounts(o.Accounts)
	err = s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: time.Minute}}, 86400)
	err = errors.Join(err, s.Start(), allowed)
	if err == nil {
		_ = os.Remove(filepath.Join(filepath.Dir(target), "sugaar.exe")) // where it was before having its own program
	}
	return err
}

// insist repeats for a few seconds: Windows takes a while to let go of the files and the name of a
// service that has just stopped.
func insist(f func() error) error {
	var err error
	for range 40 {
		if err = f(); err == nil {
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return err
}

func same(a, b string) bool {
	x, err1 := os.Stat(a)
	y, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(x, y)
}

func removeService(m *mgr.Mgr) error {
	s, err := m.OpenService(service)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	} else if err != nil {
		return err
	}
	defer s.Close()
	_, _ = s.Control(svc.Stop)
	for range 40 {
		e, err := s.Query()
		if err != nil || e.State == svc.Stopped {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	return s.Delete()
}

func Uninstall() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return msg.E("To uninstall, open the terminal as administrator")
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	err = errors.Join(removeService(m), allowAccounts(false), insist(func() error { return os.RemoveAll(Folder()) }))
	if own, e := os.Executable(); e == nil && !same(own, installedProgram()) {
		err = errors.Join(err, insist(func() error { return os.RemoveAll(filepath.Dir(installedProgram())) }))
	}
	return err
}

type job struct {
	program  string
	accounts bool
}

func (t job) Execute(_ []string, requests <-chan svc.ChangeRequest, states chan<- svc.Status) (bool, uint32) {
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	end := make(chan error, 1)
	go func() {
		// The last thing that happened stays in a file that is overwritten. In English: a service has no language.
		end <- Run(ctx, Folder(), t.program, t.accounts, func(m msg.M) {
			_ = os.WriteFile(filepath.Join(Folder(), "last.txt"), fmt.Appendf(nil, "%s %s\r\n", time.Now().Format(time.RFC3339), m), 0o600)
		})
	}()
	states <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-end:
			if err != nil {
				return true, 1
			}
			return false, 0
		case p := <-requests:
			switch p.Cmd {
			case svc.Interrogate:
				states <- p.CurrentStatus
			case svc.Stop, svc.Shutdown:
				states <- svc.Status{State: svc.StopPending}
				stop()
			}
		}
	}
}

// AsService answers to Windows if it was the one that started the program.
func AsService(program string, accounts bool) (bool, error) {
	if es, err := svc.IsWindowsService(); err != nil || !es {
		return false, err
	}
	return true, svc.Run(service, job{program, accounts})
}

// On Windows the file inherits the permissions of the folder.
func ownedBy(*os.File, string) error { return nil }
