package web

import (
	"crypto/tls"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vcarulla/sugaar/internal/channel"
)

// An agent looks for the server that created its code and does not report to any other. From here it would
// look as if nobody had called, so those attempts are kept to explain them. Only the address is known: who it
// is was not proven. They live in memory, because anyone on the network can cause one.
type strangers struct {
	mu      sync.Mutex
	seen    map[string]time.Time // by address
	changes int                  // so that the page notices
}

type stranger struct {
	Address string `json:"address"`
	Time    string `json:"time"`
}

const (
	maxStrangers = 20
	strangerLife = 3 * time.Hour // an agent that fails tries again every hour and a bit at most
)

var identityName = regexp.MustCompile(`^[0-9a-f]{32}$`)

// looksElsewhere tells whether an agent asked for a Sugaar that is not this one.
func (x *identities) looksElsewhere(name string) bool {
	return identityName.MatchString(name) && name != channel.NameOf(x.current) && (x.previous == "" || name != channel.NameOf(x.previous))
}

// certificate answers an agent, and remembers it if it was looking for another Sugaar.
func (s *Server) certificate(h *tls.ClientHelloInfo) *tls.Certificate {
	ids := s.network.ids.Load()
	if a, ok := h.Conn.RemoteAddr().(*net.TCPAddr); ok && ids.looksElsewhere(h.ServerName) {
		s.strangers.note(a.IP.String(), time.Now())
	}
	return ids.choose(h.ServerName)
}

func (x *strangers) note(address string, when time.Time) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.expire(when)
	if _, has := x.seen[address]; !has {
		if len(x.seen) >= maxStrangers {
			oldest := ""
			for a, t := range x.seen {
				if oldest == "" || t.Before(x.seen[oldest]) {
					oldest = a
				}
			}
			delete(x.seen, oldest)
		}
		x.changes++ // repeating itself does not make the page refresh
	}
	if x.seen == nil {
		x.seen = map[string]time.Time{}
	}
	x.seen[address] = when
}

// forget is for when that address manages to get in.
func (x *strangers) forget(remote string) {
	address, _, err := net.SplitHostPort(remote)
	if err != nil {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if _, has := x.seen[address]; has {
		delete(x.seen, address)
		x.changes++
	}
}

func (x *strangers) expire(now time.Time) {
	for a, t := range x.seen {
		if now.Sub(t) > strangerLife {
			delete(x.seen, a)
			x.changes++
		}
	}
}

// list gives the most recent first, and a number that changes when the list does.
func (x *strangers) list(now time.Time) ([]stranger, int) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.expire(now)
	out := []stranger{}
	for a, t := range x.seen {
		out = append(out, stranger{a, t.Format(time.RFC3339)})
	}
	slices.SortFunc(out, func(a, b stranger) int {
		if c := x.seen[b.Address].Compare(x.seen[a.Address]); c != 0 {
			return c
		}
		return strings.Compare(a.Address, b.Address)
	})
	return out, x.changes
}
