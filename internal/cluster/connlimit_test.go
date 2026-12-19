package cluster

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"fmt"
	"io"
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
func serveAPI(t *testing.T, conns [3]int) (*mainSetup, string, *workerState) {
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

// A host that shares the worker's address (NAT, the same IPv6 /64) and
// keeps as many connections open as the address may have, reconnecting
// whenever one is closed, does not keep the worker out: requests without a
// known key close their connection, idle ones are closed after a while,
// and a new connection replaces one of the address's at random.
func TestSameAddressCannotHoldOutWorker(t *testing.T) {
	_, addr, st := serveAPI(t, [3]int{maxUnverified, maxUnverifiedPerIP, maxConnsPerLocation})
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

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for range maxUnverifiedPerIP {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 1)
			for ctx.Err() == nil {
				c, err := tls.Dial("tcp", addr, cfg)
				if err != nil {
					time.Sleep(10 * time.Millisecond)
					continue
				}
				stop := context.AfterFunc(ctx, func() { c.Close() })
				c.Read(buf) // until the server closes it
				stop()
				c.Close()
			}
		}()
	}
	time.Sleep(300 * time.Millisecond)
	ok := 0
	var last error
	for range 10 {
		if err := reportOnNewConn(st, addr, nil, 0); err != nil {
			last = err
		} else {
			ok++
		}
	}
	cancel()
	wg.Wait()
	if ok < 3 {
		t.Fatalf("%d of 10 new worker connections succeeded while a host at its address holds %d; last error: %v", ok, maxUnverifiedPerIP, last)
	}
}

// A flood of connections that send nothing, from more addresses than
// the total limit with one connection each, does not keep a worker's new
// connections out: those that sent nothing make room first.
func TestSilentFloodLetsWorkerIn(t *testing.T) {
	if testing.Short() {
		t.Skip("floods a local port")
	}
	total, perIP := 128, 8
	addrs := 250
	_, addr, st := serveAPI(t, [3]int{total, perIP, maxConnsPerLocation})
	try := func(n int) (ok int, last error) {
		for range n {
			if err := reportOnNewConn(st, addr, nil, 50*time.Millisecond); err != nil {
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
	ok, last := try(10)
	rate := float64(opened.Load()-start) / time.Since(t0).Seconds()
	fcancel()
	wg.Wait()
	t.Logf("flood from %d addresses (%.0f connects/s): %d/10 new worker connections succeeded; last error: %v", addrs, rate, ok, last)
	if ok < 3 {
		t.Errorf("a %.0f connects/s flood from %d addresses kept %d of 10 new worker connections out (limits %d/%d)", rate, addrs, 10-ok, total, perIP)
	}
}

// The requests with a known worker's key are limited per key before the
// key is looked up, and a refusal closes the connection.
func TestKnownKeyRequestsLimited(t *testing.T) {
	m := newMain(t)
	m.srv.pinned = auth.NewRateLimiter(addressRequestsPerMinute)
	m.srv.requests = auth.NewRateLimiter(1 << 30) // only the key's limit
	l := m.location(t, "fra")
	worker := joinedClient(t, m, m.token(t, l))
	n := addressRequestsPerMinute + 200
	ok, refused := 0, 0
	t0 := time.Now()
	for range n {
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
	// The bucket refills by one every 50 ms meanwhile.
	if refill := int(time.Since(t0) / (time.Minute / addressRequestsPerMinute)); ok > addressRequestsPerMinute+refill+1 || refused == 0 {
		t.Fatalf("%d of %d requests with a known key served (limit %d, refilled %d), %d refused", ok, n, addressRequestsPerMinute, refill, refused)
	}
}
