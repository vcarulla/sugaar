//go:build !darwin && !linux && !windows

package setup

import (
	"context"
	"errors"
)

func Application() string            { return "" }
func Installed() bool                { return false }
func Replaceable() bool              { return false }
func Install(string) (string, error) { return "", errors.ErrUnsupported }
func Uninstall() error               { return errors.ErrUnsupported }
func AtLogin() bool                  { return false }
func SetAtLogin(bool) error          { return errors.ErrUnsupported }

func unpack(context.Context, string, []byte) (string, func(), error) {
	return "", nil, errors.ErrUnsupported
}
