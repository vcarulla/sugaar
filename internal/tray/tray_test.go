//go:build windows || linux

package tray

import (
	"testing"
	"time"
)

// With or without a desktop to show it on, it ends when asked to.
func TestShowEnds(t *testing.T) {
	done, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		Icon{Tooltip: "test", Open: func() {}, Items: []Item{{Text: "one", Do: func() {}}, {}}, Leave: func() {}}.Show(done)
	}()
	time.Sleep(500 * time.Millisecond)
	close(done)
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("it goes on")
	}
}
