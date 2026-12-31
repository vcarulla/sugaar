package setup

import (
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

// Detached prepares a command to go on after the one that starts it ends, without a window.
func Detached(program string, args ...string) *exec.Cmd {
	c := exec.Command(program, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP}
	return c
}
