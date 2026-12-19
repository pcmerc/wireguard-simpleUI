package cluster

import (
	"container/list"
	"context"
	"crypto/tls"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// limitListener bounds the open connections of the worker API without
// ever making Accept wait, so connections that never authenticate cannot
// keep workers out.
//
// Every connection starts unverified, and must become verified within
// ttl; the server also closes it after any response while it is still
// unverified, so an unverified connection serves one request at most.
// Unverified connections are limited per address (IPv6: per /64) and in
// all. A new connection over the limit of its address replaces one of
// that address's chosen at random, and one over the total limit replaces
// one of the address that has the most, chosen at random among equals,
// and among the connections that have not sent anything yet if there are
// any (a worker starts the TLS handshake at once). A flood from a few
// addresses thus pushes out mostly its own connections, and no flood
// makes a worker's new connection, still being verified, the sure victim.
// A connection on which a request carries the key of a known worker
// becomes verified: it then counts only for its location, which keeps its
// newest perLocation connections.
type limitListener struct {
	net.Listener
	total, perIP, perLocation int
	ttl                       time.Duration

	mu         sync.Mutex
	seq        uint64
	n          int                   // unverified connections
	unverified map[string]*list.List // per address, *limitConn oldest first
	locations  map[string]*list.List
}

// unverifiedTTL is how long a connection may stay unverified: a worker
// sends its first request right after the TLS handshake.
const unverifiedTTL = 10 * time.Second

func newLimitListener(ln net.Listener, total, perIP, perLocation int) *limitListener {
	return &limitListener{Listener: ln, total: total, perIP: perIP, perLocation: perLocation, ttl: unverifiedTTL,
		unverified: map[string]*list.List{}, locations: map[string]*list.List{}}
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

	heard atomic.Bool // it sent something

	// Guarded by l.mu.
	state    connState
	elem     *list.Element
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
	if ll := l.unverified[key]; ll != nil && ll.Len() >= l.perIP {
		victim = randomConn(ll, false)
	} else if l.n >= l.total {
		victim = l.victim()
	}
	if victim != nil {
		l.forget(victim)
	}
	l.seq++
	lc := &limitConn{Conn: c, l: l, key: key, seq: l.seq}
	ll := l.unverified[key]
	if ll == nil {
		ll = list.New()
		l.unverified[key] = ll
	}
	lc.elem = ll.PushBack(lc)
	l.n++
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

// victim returns the unverified connection to close for a new one: one of
// the address that has the most, both chosen at random among equals,
// among the connections that have not sent anything if there are any
// (l.mu held, l.n > 0).
func (l *limitListener) victim() *limitConn {
	silent := false
	for _, ll := range l.unverified {
		if countConns(ll, true) > 0 {
			silent = true
			break
		}
	}
	var most []*list.List
	mostN := 0
	for _, ll := range l.unverified {
		switch n := countConns(ll, silent); {
		case n == 0:
		case n > mostN:
			most, mostN = append(most[:0], ll), n
		case n == mostN:
			most = append(most, ll)
		}
	}
	return randomConn(most[rand.IntN(len(most))], silent)
}

// countConns returns the number of connections in ll, or of those that
// have not sent anything.
func countConns(ll *list.List, silent bool) int {
	if !silent {
		return ll.Len()
	}
	n := 0
	for e := ll.Front(); e != nil; e = e.Next() {
		if !e.Value.(*limitConn).heard.Load() {
			n++
		}
	}
	return n
}

// randomConn returns a connection of ll chosen at random, among those that
// have not sent anything if silent (ll has one).
func randomConn(ll *list.List, silent bool) *limitConn {
	i := rand.IntN(countConns(ll, silent))
	for e := ll.Front(); ; e = e.Next() {
		c := e.Value.(*limitConn)
		if silent && c.heard.Load() {
			continue
		}
		if i == 0 {
			return c
		}
		i--
	}
}

// Read notes that c sent something.
func (c *limitConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 && !c.heard.Load() {
		c.heard.Store(true)
	}
	return n, err
}

// forget stops counting c (l.mu held).
func (l *limitListener) forget(c *limitConn) {
	switch c.state {
	case connUnverified:
		if c.timer != nil {
			c.timer.Stop()
		}
		ll := l.unverified[c.key]
		ll.Remove(c.elem)
		if ll.Len() == 0 {
			delete(l.unverified, c.key)
		}
		l.n--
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
	return l.n, per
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
