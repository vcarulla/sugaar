package match

import "testing"

func TestLimitPerHost(t *testing.T) {
	room := limited()
	for range MaxPerHost {
		if !room(&Finding{Host: "h1", Priority: 5}) {
			t.Fatal("too early")
		}
	}
	if room(&Finding{Host: "h1", Priority: 3}) || !room(&Finding{Host: "h2", Priority: 5}) || !room(&Finding{Component: "nas", Priority: 5}) {
		t.Fatal("wrong limit")
	}
	for range MaxPerHost {
		if !room(&Finding{Host: "h1", Priority: 1}) {
			t.Fatal("the urgent ones have their own room")
		}
	}
	if room(&Finding{Host: "h1", Priority: 1}) {
		t.Fatal("no limit for the urgent ones")
	}
}
