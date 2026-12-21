package cluster

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
)

// serveAPI starts the real worker API (limitListener included) with the
// given connection limits and returns a joined worker's state.
func serveAPI(t *testing.T, conns [2]int) (*mainSetup, string, *workerState) {
	t.Helper()
	m := newMain(t)
	m.srv.conns = conns
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go m.srv.Serve(ctx, addr, m.id)
	m.addr = addr
	l := m.location(t, "fra")
	w := newWorker(t, t.TempDir(), newBox(t), m.token(t, l))
	var st *workerState
	for range 50 {
		var err error
		if st, err = w.join(ctx, nil); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if st == nil {
		t.Fatal("the worker could not join")
	}
	return m, addr, st
}

// reportOnNewConn is one status report of the known worker on a new
// connection, from local (nil: any), with oneWay latency on each write.
func reportOnNewConn(st *workerState, addr string, local net.Addr, oneWay time.Duration) error {
	id := &Identity{Key: ed25519.NewKeyFromSeed(st.TLSKey), Cert: st.TLSCert}
	c, err := newClient(st.MainCert, id)
	if err != nil {
		return err
	}
	tr := c.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, network, a string) (net.Conn, error) {
		cn, err := (&net.Dialer{LocalAddr: local}).DialContext(ctx, network, a)
		if err != nil {
			return nil, err
		}
		if oneWay > 0 {
			return slowConn{cn, oneWay}, nil
		}
		return cn, nil
	}
	tr.DisableKeepAlives = true
	c.Timeout = 5 * time.Second
	resp, err := c.Post("https://"+addr+pathStatus, "application/json", strings.NewReader("{}"))
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// floodTries is the outcome of floodReports.
type floodTries struct {
	n, failed int
	accepted  int     // connections accepted during the reports, the worker's not counted
	expect    float64 // failed reports expected at most
	chance    float64 // of so many failed reports or more, at most
	last      error
}

// floodReports makes n status reports of the known worker, each on a new
// connection, during a flood that keeps the server's unverified
// connections at their limit, total. Each connection accepted while one
// of the worker's waits to be verified closes it with a chance of at most
// share/total, as the victim choice promises. How many are accepted
// meanwhile depends on the machine's speed, so it counts those accepted
// during the reports and gives the chance, under that promise, of as many
// failed reports or more. A report that fails ends early and counts fewer
// connections, which only makes that chance larger.
func floodReports(m *mainSetup, st *workerState, addr string, n, total int, share float64, oneWay time.Duration) floodTries {
	l := m.srv.limit.Load()
	accepted := func() uint64 {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.seq
	}
	r := floodTries{n: n}
	for range n {
		before := accepted()
		if err := reportOnNewConn(st, addr, nil, oneWay); err != nil {
			r.failed++
			r.last = err
		}
		r.accepted += max(int(accepted()-before)-1, 0) // the worker's own is no threat
	}
	p := share / float64(total)
	r.expect = float64(r.accepted) * p
	// The chance of at least r.failed hits in r.accepted tries of p.
	term, below := math.Pow(1-p, float64(r.accepted)), 0.0
	for k := range r.failed {
		below += term
		term *= float64(r.accepted-k) / float64(k+1) * p / (1 - p)
	}
	r.chance = max(1-below, 0)
	return r
}

// A host that shares the worker's address (NAT, the same IPv6 /64) and
// opens connections as fast as it can, filling the limit, does not keep
// the worker out: requests without a known key close their connection,
// and a new connection over the limit replaces one picked from all, not
// from the address's few.
func TestSameAddressCannotHoldOutWorker(t *testing.T) {
	if testing.Short() {
		t.Skip("floods a local port")
	}
	total := 128 // the real limit, scaled down for the open files of CI
	m, addr, st := serveAPI(t, [2]int{total, maxConnsPerLocation})
	attacker, _ := NewIdentity(false)
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"},
		Certificates: []tls.Certificate{attacker.TLSCertificate()}}
	// A request for an unknown path is answered, and the connection
	// closed.
	c, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "GET /nope HTTP/1.1\r\nHost: x\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != http.StatusNotFound || !resp.Close {
		t.Fatalf("unknown path: %v %+v", err, resp)
	}
	c.Close()

	// Plain TCP connections from the worker's address, about 500 a
	// second, each held until the server closes it.
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var opened atomic.Int64
	pace := time.NewTicker(2 * time.Millisecond)
	defer pace.Stop()
	for range 2 * total {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 1)
			for ctx.Err() == nil {
				select {
				case <-ctx.Done():
					return
				case <-pace.C:
				}
				c, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
				if err != nil {
					continue
				}
				opened.Add(1)
				stop := context.AfterFunc(ctx, func() { c.Close() })
				c.Read(buf) // until the server closes it
				stop()
				c.Close()
			}
		}()
	}
	time.Sleep(500 * time.Millisecond)
	start, t0 := opened.Load(), time.Now()
	// From the same address, 25 ms away (one way). All the unverified
	// connections are from that address, so each new one closes one of
	// them picked at random.
	r := floodReports(m, st, addr, 10, total, 1, 25*time.Millisecond)
	rate := float64(opened.Load()-start) / time.Since(t0).Seconds()
	cancel()
	wg.Wait()
	t.Logf("%.0f connects/s from the worker's address: %d/%d new worker connections failed, at most %.1f expected (%d accepted meanwhile); last error: %v", rate, r.failed, r.n, r.expect, r.accepted, r.last)
	if r.chance < 1e-4 {
		t.Fatalf("%d of %d new worker connections failed while a host at its address opened %.0f connections a second (limit %d): a chance of %.1g if the connection to close were picked at random from all; last error: %v", r.failed, r.n, rate, total, r.chance, r.last)
	}
}

// A flood from more addresses than the limit, one connection each, does
// not keep a worker's new connections out, also when every connection
// sends a byte so that none looks newer than the worker's.
func TestFloodLetsWorkerIn(t *testing.T) {
	if testing.Short() {
		t.Skip("floods a local port")
	}
	total := 128
	addrs := 250
	m, addr, st := serveAPI(t, [2]int{total, maxConnsPerLocation})
	try := func(n int) (ok int, last error) {
		for range n {
			if err := reportOnNewConn(st, addr, nil, 20*time.Millisecond); err != nil {
				last = err
			} else {
				ok++
			}
		}
		return
	}
	if ok, err := try(3); ok != 3 {
		t.Fatalf("without a flood: %d/3 (%v)", ok, err)
	}
	fctx, fcancel := context.WithCancel(context.Background())
	defer fcancel()
	pace := make(chan struct{})
	go func() {
		tk := time.NewTicker(time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-fctx.Done():
				return
			case <-tk.C:
				select {
				case pace <- struct{}{}:
				default:
				}
			}
		}
	}()
	var wg sync.WaitGroup
	var opened atomic.Int64
	for i := range addrs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 3, byte(1+i))}, Timeout: time.Second}
			buf := make([]byte, 1)
			for fctx.Err() == nil {
				select {
				case <-fctx.Done():
					return
				case <-pace:
				}
				c, err := d.DialContext(fctx, "tcp", addr)
				if err != nil {
					time.Sleep(time.Millisecond)
					continue
				}
				opened.Add(1)
				c.Write([]byte{0x16}) // the first byte of a TLS record
				stop := context.AfterFunc(fctx, func() { c.Close() })
				c.SetReadDeadline(time.Now().Add(3 * time.Second))
				c.Read(buf)
				stop()
				c.Close()
			}
		}()
	}
	time.Sleep(300 * time.Millisecond)
	start := opened.Load()
	t0 := time.Now()
	// The worker's address holds one unverified connection, the worker's,
	// and no address holds fewer, so a new connection closes it at most
	// as often as one picked at random from all.
	r := floodReports(m, st, addr, 10, total, 1, 20*time.Millisecond)
	rate := float64(opened.Load()-start) / time.Since(t0).Seconds()
	fcancel()
	wg.Wait()
	t.Logf("flood from %d addresses (%.0f connects/s): %d/%d new worker connections failed, at most %.1f expected (%d accepted meanwhile); last error: %v", addrs, rate, r.failed, r.n, r.expect, r.accepted, r.last)
	if r.chance < 1e-4 {
		t.Errorf("a %.0f connects/s flood from %d addresses kept %d of %d new worker connections out (limit %d): a chance of %.1g with the victim choice promised; last error: %v", rate, addrs, r.failed, r.n, total, r.chance, r.last)
	}
}

// "OPTIONS *" is no way to keep an unverified connection open: it is
// answered by the API's handler, which closes the connection after it.
func TestOptionsStarClosesUnverified(t *testing.T) {
	_, addr, _ := serveAPI(t, [2]int{maxUnverified, maxConnsPerLocation})
	attacker, _ := NewIdentity(false)
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"},
		Certificates: []tls.Certificate{attacker.TLSCertificate()}}
	c, err := tls.Dial("tcp", addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\nOPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if !resp.Close {
		t.Errorf("OPTIONS * answered %d without closing the connection", resp.StatusCode)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := http.ReadResponse(br, nil); err == nil {
		t.Fatal("a second request was served on an unverified connection")
	}
}

// The requests with a known worker's key are limited per key before the
// key is looked up, and a refusal closes the connection.
func TestKnownKeyRequestsLimited(t *testing.T) {
	m := newMain(t)
	// A small limit that does not refill during the test, however slow.
	const limit = 20
	m.srv.pinned = auth.NewRateLimiterPer(limit, 24*time.Hour)
	m.srv.requests = auth.NewRateLimiter(1 << 30) // only the key's limit
	l := m.location(t, "fra")
	worker := joinedClient(t, m, m.token(t, l))
	ok, refused := 0, 0
	for range limit + 10 {
		resp, err := worker.Post("https://"+m.addr+pathStatus, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusNoContent:
			ok++
		case http.StatusTooManyRequests:
			if !resp.Close {
				t.Fatal("a refusal kept the connection open")
			}
			refused++
		default:
			t.Fatalf("status %d", resp.StatusCode)
		}
	}
	if ok != limit || refused != 10 {
		t.Fatalf("%d requests with a known key served (limit %d), %d refused", ok, limit, refused)
	}
}
