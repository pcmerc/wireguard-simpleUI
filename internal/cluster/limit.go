package cluster

import (
	"container/list"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync"
)

// limitListener bounds the open connections of the worker API without
// ever making Accept wait, so connections that never authenticate cannot
// keep workers out.
//
// Every connection starts unverified. Unverified connections are limited
// per address (IPv6: per /64): one over the limit is closed at once. They
// are also limited in all: when that limit is reached, the oldest
// unverified connection is closed to make room for the new one. A
// connection on which a request carries the key of a known worker becomes
// verified: it then counts only for its location, which keeps its newest
// perLocation connections.
type limitListener struct {
	net.Listener
	total, perIP, perLocation int

	mu         sync.Mutex
	unverified list.List // *limitConn, oldest first
	ips        map[string]int
	locations  map[string]*list.List
}

func newLimitListener(ln net.Listener, total, perIP, perLocation int) *limitListener {
	return &limitListener{Listener: ln, total: total, perIP: perIP, perLocation: perLocation, ips: map[string]int{}, locations: map[string]*list.List{}}
}

type connState int

const (
	connUnverified connState = iota
	connVerified
	connClosed
)

// limitConn is a connection counted by a limitListener.
type limitConn struct {
	net.Conn
	l   *limitListener
	key string

	// Guarded by l.mu.
	state    connState
	elem     *list.Element
	location string
}

func addrKey(a net.Addr) string {
	key := a.String()
	if host, _, err := net.SplitHostPort(key); err == nil {
		key = ipKey(host)
	}
	return key
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		key := addrKey(c.RemoteAddr())
		l.mu.Lock()
		if l.ips[key] >= l.perIP {
			l.mu.Unlock()
			_ = c.Close() // refused: nothing to report
			continue
		}
		var oldest *limitConn
		if l.unverified.Len() >= l.total {
			oldest = l.unverified.Front().Value.(*limitConn)
			l.forget(oldest)
		}
		lc := &limitConn{Conn: c, l: l, key: key}
		lc.elem = l.unverified.PushBack(lc)
		l.ips[key]++
		l.mu.Unlock()
		if oldest != nil {
			_ = oldest.Conn.Close() // evicted: its server goroutine sees the error
		}
		return lc, nil
	}
}

// forget stops counting c (l.mu held).
func (l *limitListener) forget(c *limitConn) {
	switch c.state {
	case connUnverified:
		l.unverified.Remove(c.elem)
		if l.ips[c.key]--; l.ips[c.key] <= 0 {
			delete(l.ips, c.key)
		}
	case connVerified:
		ll := l.locations[c.location]
		ll.Remove(c.elem)
		if ll.Len() == 0 {
			delete(l.locations, c.location)
		}
	}
	c.state, c.elem = connClosed, nil
}

// counts returns the unverified connections and the verified ones of
// each location (tests).
func (l *limitListener) counts() (int, map[string]int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	per := map[string]int{}
	for id, ll := range l.locations {
		per[id] = ll.Len()
	}
	return l.unverified.Len(), per
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.l.mu.Lock()
	if c.state != connClosed {
		c.l.forget(c)
	}
	c.l.mu.Unlock()
	return err
}

// verify counts c for location from now on, closing the location's
// oldest connection if it has too many.
func (c *limitConn) verify(location string) {
	l := c.l
	l.mu.Lock()
	if c.state != connUnverified {
		l.mu.Unlock()
		return
	}
	l.forget(c)
	var oldest *limitConn
	if ll := l.locations[location]; ll != nil && ll.Len() >= l.perLocation {
		oldest = ll.Front().Value.(*limitConn)
		l.forget(oldest)
	}
	ll := l.locations[location]
	if ll == nil {
		ll = list.New()
		l.locations[location] = ll
	}
	c.state, c.location = connVerified, location
	c.elem = ll.PushBack(c)
	l.mu.Unlock()
	if oldest != nil {
		_ = oldest.Conn.Close() // evicted: its server goroutine sees the error
	}
}

type connKey struct{}

// withConn keeps a request's connection in its context, so a handler can
// mark it verified.
func withConn(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connKey{}, c)
}

// verifyConn counts the connection of r for location: a known worker
// sent it.
func verifyConn(r *http.Request, location string) {
	c, _ := r.Context().Value(connKey{}).(net.Conn)
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	if lc, ok := c.(*limitConn); ok {
		lc.verify(location)
	}
}
