package cluster

import (
	"net"
	"testing"
	"time"
)

// closingConn is a connection that says whether it was closed.
type closingConn struct {
	net.Conn
	closed bool
}

func (c *closingConn) Close() error { c.closed = true; return nil }

func (c *closingConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1024}
}

// A location's oldest connection is closed, not only forgotten, for one too
// many; a connection counts once however many requests come on it, and is not
// closed by the time for those that sent none; and nothing stays once all are
// closed.
func TestLimitListenerPerLocation(t *testing.T) {
	ch := make(chan net.Conn, 1)
	l := newLimitListener(chanListener{c: ch}, 10, 2)
	l.ttl = time.Hour
	var raw []*closingConn
	var conns []*limitConn
	open := func(location string) {
		t.Helper()
		r := &closingConn{}
		ch <- r
		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		lc := c.(*limitConn)
		raw, conns = append(raw, r), append(conns, lc)
		for range 3 {
			lc.verify(location)
		}
		lc.expire() // its timer ran out in this moment
	}
	check := func(when string, a, b int, closed ...bool) {
		t.Helper()
		n, per := l.counts()
		if n != 0 || per["a"] != a || per["b"] != b {
			t.Errorf("%s: %d without a location, %v", when, n, per)
		}
		for i, want := range closed {
			if raw[i].closed != want {
				t.Errorf("%s: connection %d: closed %t", when, i, raw[i].closed)
			}
		}
	}
	open("a")
	open("a")
	open("b")
	check("as many as may be", 2, 1, false, false, false)
	open("a")
	check("one too many", 2, 1, true, false, false, false)
	conns[0].verify("a") // its last request, which was under way
	check("a request on the one that was closed", 2, 1, true, false, false, false)
	for _, c := range conns {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
		_ = c.Close()
	}
	check("all closed", 0, 0, true, true, true, true)
	if len(l.locations) != 0 || len(l.byAddr) != 0 {
		t.Errorf("left: %d locations, %d addresses", len(l.locations), len(l.byAddr))
	}
}
