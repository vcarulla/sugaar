package agent

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/vcarulla/sugaar/internal/channel"
)

func TestReplyIsNotTrusted(t *testing.T) {
	for v, want := range map[string]time.Duration{"15": 15 * time.Minute, "1440": 24 * time.Hour, "": 0, "1": 0, "-15": 0, "999999999999999999999": 0, "x": 0} {
		h := http.Header{}
		h.Set(channel.PaceHeader, v)
		if a := replyOf(h); a.every != want || a.asked {
			t.Error(v, a)
		}
	}
}

func TestRest(t *testing.T) {
	old := checkEvery
	checkEvery = 5 * time.Millisecond
	defer func() { checkEvery = old }()
	took := func(wait time.Duration, check func() (reply, error)) time.Duration {
		began := time.Now()
		if !rest(t.Context(), wait, check) {
			t.Fatal("canceled")
		}
		return time.Since(began)
	}
	if d := took(20*time.Millisecond, nil); d < 20*time.Millisecond {
		t.Error("too early", d)
	}
	n := 0
	if d := took(time.Hour, func() (reply, error) { n++; return reply{asked: n == 3}, nil }); d > 10*time.Second || n != 3 {
		t.Error("it did not listen", d, n)
	}
	// The pace changes while it waits, also after an error.
	n = 0
	took(time.Hour, func() (reply, error) {
		if n++; n == 1 {
			return reply{}, errors.New("no")
		}
		return reply{every: time.Millisecond}, nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if rest(ctx, time.Hour, nil) {
		t.Error("it went on")
	}
}
