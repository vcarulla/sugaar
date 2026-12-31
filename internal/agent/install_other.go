//go:build !linux && !windows && !darwin

package agent

import (
	"context"

	"github.com/vcarulla/sugaar/internal/msg"
)

var errUnsupported = msg.E("The agent can be installed on Linux, Windows and macOS")

func Folder() string                                 { return "" }
func Install(context.Context, string, Options) error { return errUnsupported }
func Uninstall() error                               { return errUnsupported }
func AsService(string, bool) (bool, error)           { return false, nil }
