//go:build windows || linux

package tray

import (
	"runtime"

	"fyne.io/systray"
)

func setIcon() { systray.SetIcon(picture) }

// Show keeps the icon until done is closed. There may be no desktop to show it on: closing does not depend on it.
func (i Icon) Show(done <-chan struct{}) {
	go func() {
		runtime.LockOSThread() // Windows sends the clicks to the thread that made the icon
		systray.Run(i.ready, i.Leave)
	}()
	<-done
	systray.Quit()
}
