//go:build !linux && !windows && !darwin

package report

import (
	"context"

	"github.com/vcarulla/sugaar/internal/msg"
)

func (i *Report) read(context.Context) error {
	return msg.E("The agent runs on Linux, Windows and macOS")
}
