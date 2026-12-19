package cluster

// A connection is verified only after its TLS handshake and first
// request. A flood of plain TCP connections from a few addresses, faster
// than that, must not evict a worker's new connections: the listener
// closes the connections of the address that holds the most.

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// slowConn delays every write by d, like a link with that one-way latency.
type slowConn struct {
	net.Conn
	d time.Duration
}

func (c slowConn) Write(b []byte) (int, error) {
	time.Sleep(c.d)
	return c.Conn.Write(b)
}

func TestConnectFloodLetsNewWorkerConnectionsIn(t *testing.T) {
	if testing.Short() {
		t.Skip("floods a local port")
	}
	m := newMain(t)
	total, perIP := 64, 8
	addrs, workers, perTick := 16, 128, 1
	m.srv.conns = [3]int{total, perIP, maxConnsPerLocation}
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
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
	id := &Identity{Key: ed25519.NewKeyFromSeed(st.TLSKey), Cert: st.TLSCert}
	// A worker 50 ms away (one way), on a fresh connection each time.
	honest := func() error {
		c, err := newClient(st.MainCert, id)
		if err != nil {
			return err
		}
		tr := c.Transport.(*http.Transport)
		tr.DialContext = func(ctx context.Context, network, a string) (net.Conn, error) {
			cn, err := (&net.Dialer{}).DialContext(ctx, network, a)
			if err != nil {
				return nil, err
			}
			return slowConn{cn, 50 * time.Millisecond}, nil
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
	try := func(n int) (ok int, last error) {
		for range n {
			if err := honest(); err != nil {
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

	// The flood: 128 goroutines on 16 addresses, each opening a plain TCP
	// connection, holding it until the server evicts it, and opening the
	// next one.
	fctx, fcancel := context.WithCancel(ctx)
	// Paced to about 1000 (perTick*1000) connects a second in all.
	pace := make(chan struct{})
	go func() {
		tk := time.NewTicker(time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-fctx.Done():
				return
			case <-tk.C:
				for range perTick {
					select {
					case pace <- struct{}{}:
					default:
					}
				}
			}
		}
	}()
	var wg sync.WaitGroup
	var opened atomic.Int64
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 1, byte(2+i%addrs))}, Timeout: time.Second}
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
				c.Read(buf) // returns when evicted
				stop()
				c.Close()
			}
		}()
	}
	time.Sleep(300 * time.Millisecond)
	start := opened.Load()
	t0 := time.Now()
	ok, last := try(5)
	rate := float64(opened.Load()-start) / time.Since(t0).Seconds()
	fcancel()
	wg.Wait()
	t.Logf("during the flood (%.0f connects/s): %d/5 new worker connections succeeded; last error: %v", rate, ok, last)
	if ok == 0 {
		t.Errorf("a worker on a new connection could not get in during a %.0f connects/s flood from %d addresses (limits %d/%d)", rate, addrs, total, perIP)
	}
	if ok, err := try(2); ok != 2 {
		t.Fatalf("after the flood: %d/2 (%v)", ok, err)
	}
}
