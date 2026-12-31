//go:build !darwin && !linux && !windows

package setup

import "errors"

func Application() string            { return "" }
func Installed() bool                { return false }
func Install(string) (string, error) { return "", errors.ErrUnsupported }
func Uninstall() error               { return errors.ErrUnsupported }
func AtLogin() bool                  { return false }
func SetAtLogin(bool) error          { return errors.ErrUnsupported }
