//go:build unix

package setup

import (
	"os"
	"os/exec"
	"syscall"
)

func replace(fresh, path string) error { return os.Rename(fresh, path) }

func quiet(c *exec.Cmd) *exec.Cmd { return c }

// Detached prepares a command to go on after the one that starts it ends.
func Detached(program string, args ...string) *exec.Cmd {
	c := exec.Command(program, args...)
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return c
}
