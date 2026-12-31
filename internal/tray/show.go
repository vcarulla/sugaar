//go:build windows || linux || (darwin && cgo)

package tray

import "fyne.io/systray"

func (i Icon) ready() {
	setIcon()
	systray.SetTooltip(i.Tooltip)
	// They come from the thread that draws the icon: it cannot be kept waiting.
	systray.SetOnTapped(func() { go i.Open() })
	for _, x := range i.Items {
		if x.Text == "" {
			systray.AddSeparator()
			continue
		}
		m := systray.AddMenuItem(x.Text, "")
		go func() {
			for range m.ClickedCh {
				x.Do()
			}
		}()
	}
}
