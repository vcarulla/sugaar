// Package tray shows an icon next to the clock while Sugaar goes on without a window: closing the page does
// not close the program, and nothing else would tell.
package tray

// Item of the menu. Without text, a line that separates.
type Item struct {
	Text string
	Do   func()
}

// Icon is what is shown.
type Icon struct {
	Tooltip string
	Open    func() // a click on it
	Items   []Item // with the other button
	// Leave is called when the system ends the session. It has to return once everything is saved.
	Leave func()
}
