package cluster

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Connections and join attempts are counted per IPv4 address and per IPv6
// /64, whatever their port or zone, and an IPv4 address written as IPv6
// counts as itself: a host cannot spread itself over many keys.
func TestAddressKeys(t *testing.T) {
	tcp := func(s string) net.Addr {
		a, err := net.ResolveTCPAddr("tcp", s)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	same := [][2]string{
		{"192.0.2.1:1", "192.0.2.1:65000"},
		{"[2001:db8:1:2::1]:1", "[2001:db8:1:2:ffff:ffff:ffff:ffff]:2"},
		{"[fe80::1%eth0]:1", "[fe80::2%eth1]:2"},
		{"[::ffff:192.0.2.1]:1", "192.0.2.1:2"},
	}
	for _, p := range same {
		if a, b := addrKey(tcp(p[0])), addrKey(tcp(p[1])); a != b {
			t.Errorf("%s and %s: keys %q and %q", p[0], p[1], a, b)
		}
	}
	diff := [][2]string{
		{"192.0.2.1:1", "192.0.2.2:1"},
		{"[2001:db8:1:2::1]:1", "[2001:db8:1:3::1]:1"},
		{"192.0.2.1:1", "[2001:db8::c000:201]:1"},
	}
	for _, p := range diff {
		if a, b := addrKey(tcp(p[0])), addrKey(tcp(p[1])); a == b {
			t.Errorf("%s and %s share key %q", p[0], p[1], a)
		}
	}
	for _, p := range [][2]string{
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{"2001:db8:1:2::1", "2001:db8:1:2::abcd"},
		{"fe80::1%eth0", "fe80::1"},
	} {
		if a, b := ipKey(p[0]), ipKey(p[1]); a != b {
			t.Errorf("ipKey(%s) = %q, ipKey(%s) = %q", p[0], a, p[1], b)
		}
	}
}

// recordedConn records whether it was closed.
type recordedConn struct {
	fakeConn
	closed *atomic.Bool
}

func (c recordedConn) Close() error { c.closed.Store(true); return nil }

// A connection over the limit closes one chosen as victim does, from the
// addresses that hold the most: here the worker's single connection,
// among eight from one other address, is closed in about one Accept in
// 81, where closing one at random would close it in one in nine.
func TestAcceptClosesFromBusiestAddress(t *testing.T) {
	const trials = 3000
	hits := 0
	for range trials {
		l := newLimitListener(nil, 9, 8)
		l.ttl = time.Hour
		ch := make(chan net.Conn, 10)
		l.Listener = chanListener{c: ch}
		for range 8 {
			ch <- fakeFrom("192.0.2.1")
		}
		var closed atomic.Bool
		ch <- recordedConn{fakeConn: fakeFrom("198.51.100.7").(fakeConn), closed: &closed}
		ch <- fakeFrom("203.0.113.9")
		for range 10 {
			if _, err := l.Accept(); err != nil {
				t.Fatal(err)
			}
		}
		if closed.Load() {
			hits++
		}
	}
	// Expected 3000/81 ≈ 37 (σ ≈ 6); at random 3000/9 ≈ 333.
	if hits > 120 {
		t.Errorf("the worker's connection was closed in %d of %d Accepts over the limit, want about %d", hits, trials, trials/81)
	}
	if hits == 0 {
		t.Errorf("never closed in %d trials: the test does not reach the eviction", trials)
	}
}
