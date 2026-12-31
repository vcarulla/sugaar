//go:build unix

package vault

import "syscall"

// onlyForOwner keeps other users from reading anything this program creates.
func onlyForOwner() { syscall.Umask(0o077) }
