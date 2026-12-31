//go:build !windows && !linux && !(darwin && cgo)

package tray

// Show only waits: here there is no icon.
func (i Icon) Show(done <-chan struct{}) { <-done }
