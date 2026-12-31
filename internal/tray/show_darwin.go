//go:build cgo

package tray

import (
	_ "embed"

	"fyne.io/systray"
)

//go:embed icon_darwin.png
var picture []byte

// The system paints it light or dark, like the others in the bar.
func setIcon() { systray.SetTemplateIcon(picture, picture) }

// Show keeps the icon until done is closed. It has to be called from main: macOS only draws from there.
func (i Icon) Show(done <-chan struct{}) {
	go func() {
		<-done
		systray.Quit()
	}()
	systray.Run(i.ready, i.Leave)
	<-done
}
