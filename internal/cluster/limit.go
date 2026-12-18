package cluster

import (
	"net"
	"sync"
)

// limitListener bounds the open connections of a listener: in all, and
// per address (IPv6: per /64). At the overall limit Accept waits for a
// connection to close; a connection over an address's limit is closed
// at once.
type limitListener struct {
	net.Listener
	slots chan struct{}
	perIP int
	done  chan struct{}
	once  sync.Once

	mu  sync.Mutex
	ips map[string]int
}

func newLimitListener(ln net.Listener, total, perIP int) *limitListener {
	return &limitListener{Listener: ln, slots: make(chan struct{}, total), perIP: perIP, done: make(chan struct{}), ips: map[string]int{}}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		select {
		case l.slots <- struct{}{}:
		case <-l.done:
			return nil, net.ErrClosed
		}
		c, err := l.Listener.Accept()
		if err != nil {
			<-l.slots
			return nil, err
		}
		key := c.RemoteAddr().String()
		if host, _, err := net.SplitHostPort(key); err == nil {
			key = ipKey(host)
		}
		l.mu.Lock()
		if l.ips[key] >= l.perIP {
			l.mu.Unlock()
			c.Close()
			<-l.slots
			continue
		}
		l.ips[key]++
		l.mu.Unlock()
		return &limitConn{Conn: c, release: func() { l.release(key) }}, nil
	}
}

func (l *limitListener) release(key string) {
	l.mu.Lock()
	if l.ips[key]--; l.ips[key] <= 0 {
		delete(l.ips, key)
	}
	l.mu.Unlock()
	<-l.slots
}

func (l *limitListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
