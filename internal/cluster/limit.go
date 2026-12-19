package cluster

import (
	"container/list"
	"context"
	"crypto/tls"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"time"
)

// limitListener bounds the open connections of the worker API without
// ever making Accept wait, so connections that never authenticate cannot
// keep workers out.
//
// Every connection starts unverified, and must become verified within
// ttl; the server also closes it after any response while it is still
// unverified, so an unverified connection serves one request at most.
// Unverified connections are limited in all. A new connection over the
// limit replaces one chosen thus: of two unverified connections picked at
// random, the one whose address (IPv6: /64) has more unverified
// connections names the address, and one of that address's connections
// picked at random is closed. A flood from a few addresses thus pushes out
// almost only its own connections. A flood from many addresses closes a
// worker's new connection, still being verified, about as often as one
// picked at random from all, and one from the worker's own address at most
// twice as often, when that address holds the most. No property of a
// connection that its sender controls, such as what it sent, makes it more
// or less likely to be closed.
// A connection on which a request carries the key of a known worker
// becomes verified: it then counts only for its location, which keeps its
// newest perLocation connections.
type limitListener struct {
	net.Listener
	total, perLocation int
	ttl                time.Duration

	mu         sync.Mutex
	seq        uint64
	unverified []*limitConn            // in no order
	byAddr     map[string][]*limitConn // unverified, per address, in no order
	locations  map[string]*list.List   // verified, per location, oldest first
}

// unverifiedTTL is how long a connection may stay unverified: a worker
// sends its first request right after the TLS handshake.
const unverifiedTTL = 10 * time.Second

func newLimitListener(ln net.Listener, total, perLocation int) *limitListener {
	return &limitListener{Listener: ln, total: max(total, 1), perLocation: max(perLocation, 1), ttl: unverifiedTTL,
		byAddr: map[string][]*limitConn{}, locations: map[string]*list.List{}}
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
	seq uint64 // order of acceptance

	// Guarded by l.mu.
	state    connState
	idx      int           // in l.unverified, while unverified
	addrIdx  int           // in l.byAddr[key], while unverified
	elem     *list.Element // in l.locations[location], while verified
	location string
	timer    *time.Timer // closes it while it is unverified
}

func addrKey(a net.Addr) string {
	key := a.String()
	if host, _, err := net.SplitHostPort(key); err == nil {
		key = ipKey(host)
	}
	return key
}

func (l *limitListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	key := addrKey(c.RemoteAddr())
	l.mu.Lock()
	var victim *limitConn
	if len(l.unverified) >= l.total {
		victim = l.victim()
		l.forget(victim)
	}
	l.seq++
	lc := &limitConn{Conn: c, l: l, key: key, seq: l.seq}
	lc.idx = len(l.unverified)
	l.unverified = append(l.unverified, lc)
	lc.addrIdx = len(l.byAddr[key])
	l.byAddr[key] = append(l.byAddr[key], lc)
	lc.timer = time.AfterFunc(l.ttl, lc.expire)
	l.mu.Unlock()
	if victim != nil {
		_ = victim.Conn.Close() // evicted: its server goroutine sees the error
	}
	return lc, nil
}

// expire closes c if it is still unverified.
func (c *limitConn) expire() {
	c.l.mu.Lock()
	if c.state != connUnverified {
		c.l.mu.Unlock()
		return
	}
	c.l.forget(c)
	c.l.mu.Unlock()
	_ = c.Conn.Close()
}

// victim returns the unverified connection to close for a new one (l.mu
// held, at least one unverified connection). It reads only state guarded
// by l.mu, so it cannot change while it runs.
func (l *limitListener) victim() *limitConn {
	a := l.unverified[rand.IntN(len(l.unverified))]
	if b := l.unverified[rand.IntN(len(l.unverified))]; len(l.byAddr[b.key]) > len(l.byAddr[a.key]) {
		a = b
	}
	same := l.byAddr[a.key]
	return same[rand.IntN(len(same))]
}

// forget stops counting c (l.mu held).
func (l *limitListener) forget(c *limitConn) {
	switch c.state {
	case connUnverified:
		if c.timer != nil {
			c.timer.Stop()
		}
		last := l.unverified[len(l.unverified)-1]
		l.unverified[c.idx], last.idx = last, c.idx
		l.unverified[len(l.unverified)-1] = nil
		l.unverified = l.unverified[:len(l.unverified)-1]
		same := l.byAddr[c.key]
		lastA := same[len(same)-1]
		same[c.addrIdx], lastA.addrIdx = lastA, c.addrIdx
		same[len(same)-1] = nil
		if same = same[:len(same)-1]; len(same) == 0 {
			delete(l.byAddr, c.key)
		} else {
			l.byAddr[c.key] = same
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
	return len(l.unverified), per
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

// isUnverified reports whether c still waits for a known worker's key.
func (c *limitConn) isUnverified() bool {
	c.l.mu.Lock()
	defer c.l.mu.Unlock()
	return c.state == connUnverified
}

type connKey struct{}

// withConn keeps a request's connection in its context, so a handler can
// mark it verified.
func withConn(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connKey{}, c)
}

// requestConn returns the limitConn r came on, if any.
func requestConn(r *http.Request) *limitConn {
	c, _ := r.Context().Value(connKey{}).(net.Conn)
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	lc, _ := c.(*limitConn)
	return lc
}

// verifyConn counts the connection of r for location: a known worker
// sent it.
func verifyConn(r *http.Request, location string) {
	if lc := requestConn(r); lc != nil {
		lc.verify(location)
	}
}

// closeUnverified closes the connection after the response while it is
// unverified: it served the one request an unverified connection may.
type closeUnverified struct {
	http.ResponseWriter
	r       *http.Request
	checked bool
}

func (c *closeUnverified) check() {
	if c.checked {
		return
	}
	c.checked = true
	if lc := requestConn(c.r); lc != nil && lc.isUnverified() {
		c.ResponseWriter.Header().Set("Connection", "close")
	}
}

func (c *closeUnverified) WriteHeader(code int) {
	c.check()
	c.ResponseWriter.WriteHeader(code)
}

func (c *closeUnverified) Write(b []byte) (int, error) {
	c.check()
	return c.ResponseWriter.Write(b)
}

func (c *closeUnverified) Unwrap() http.ResponseWriter { return c.ResponseWriter }
