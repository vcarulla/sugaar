package web

import (
	"testing"

	"github.com/vcarulla/sugaar/internal/channel"
)

func TestPause(t *testing.T) {
	c := startTest(t)
	c.s.NoUpdate()
	c.enrolled()
	a := c.host("h1")
	a.join()
	for range 2 { // pausing twice does not forget the port
		c.expect(200, "POST", "/api/agents/close", `{}`)
	}
	if _, err := a.web.Get("https://" + a.c.Addresses[0]); err == nil {
		t.Fatal("it stayed open")
	}
	c.expect(200, "POST", "/api/agents/open", `{}`)
	a.expect(204, channel.ReportPath, example()) // the same port, without connecting it again
}
