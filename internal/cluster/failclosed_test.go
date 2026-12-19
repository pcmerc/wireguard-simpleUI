package cluster

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// Phases of a scripted main server.
const (
	phaseValid    = iota // a valid snapshot
	phaseInvalid         // a snapshot this worker cannot apply
	phaseRefuse          // 401: the worker was removed
	phaseDown            // 500 for everything
	phaseNoConfig        // 500 for config, 204 for status
)

// fakeMain serves a scripted main server API.
type fakeMain struct {
	phase atomic.Int32
	peer  string
	addr  string
	id    *Identity
}

func (f *fakeMain) snapshot(valid bool) *core.Snapshot {
	s := &core.Snapshot{Location: "loc", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"},
		FirewallBackend: firewall.BackendNone, OfflineLimit: 3600,
		Peers: []core.SnapshotPeer{{ID: "aa", PublicKey: f.peer, AllowedIPs: []string{"10.8.0.2/32"}}}}
	if !valid {
		s.MTU = 100
	}
	return s
}

func newFakeMain(t *testing.T) *fakeMain {
	t.Helper()
	id, err := NewIdentity(true)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := wg.GenerateKeyPair()
	f := &fakeMain{peer: kp.Public, id: id}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/join", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, joinResponse{Location: "loc", Name: "loc"})
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) {
		switch p := f.phase.Load(); p {
		case phaseValid, phaseInvalid:
			s := f.snapshot(p == phaseValid)
			if r.URL.Query().Get("have") == s.Hash() {
				time.Sleep(100 * time.Millisecond)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			writeJSON(w, http.StatusOK, configResponse{Hash: s.Hash(), Snapshot: s})
		case phaseRefuse:
			writeJSON(w, http.StatusUnauthorized, errorResponse{"removed"})
		default:
			writeJSON(w, http.StatusInternalServerError, errorResponse{"down"})
		}
	})
	mux.HandleFunc("POST /v1/status", func(w http.ResponseWriter, r *http.Request) {
		switch f.phase.Load() {
		case phaseRefuse:
			writeJSON(w, http.StatusUnauthorized, errorResponse{"removed"})
		case phaseDown:
			writeJSON(w, http.StatusInternalServerError, errorResponse{"down"})
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = TLSConfig(id)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	f.addr = strings.TrimPrefix(ts.URL, "https://")
	return f
}

func (f *fakeMain) token(t *testing.T) string {
	t.Helper()
	tok, err := EncodeToken(f.addr, secure.RandomBytes(32), f.id.Cert)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// testClock is a clock that tests move forward.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *testClock) Add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// A snapshot the worker cannot apply is not taken: the last valid one
// stays, so a later removal still disconnects every client.
func TestWorkerRefusesInvalidSnapshot(t *testing.T) {
	f := newFakeMain(t)
	w := newWorker(t, t.TempDir(), newBox(t), f.token(t))
	start(t, w)
	eventually(t, "serves the peer", func() bool { return slices.Equal(peersOf(t, w.Device), []string{f.peer}) })
	f.phase.Store(phaseInvalid)
	eventually(t, "the worker reports the invalid snapshot", func() bool { return w.Health() != nil })
	w.mu.Lock()
	kept := w.st.Snapshot.MTU == 0
	w.mu.Unlock()
	if !kept || !slices.Equal(peersOf(t, w.Device), []string{f.peer}) {
		t.Fatalf("the invalid snapshot was taken: %v", peersOf(t, w.Device))
	}
	f.phase.Store(phaseRefuse)
	eventually(t, "a removed worker drops its clients", func() bool { return len(peersOf(t, w.Device)) == 0 })
}

// Only getting its configuration counts as contact for the offline limit:
// a main server that answers status reports but no config requests does
// not keep a worker's clients connected.
func TestWorkerOfflineLimitNeedsConfig(t *testing.T) {
	f := newFakeMain(t)
	w := newWorker(t, t.TempDir(), newBox(t), f.token(t))
	clock := &testClock{now: time.Now()}
	w.now = clock.Now
	start(t, w)
	eventually(t, "serves the peer", func() bool { return slices.Equal(peersOf(t, w.Device), []string{f.peer}) })
	f.phase.Store(phaseNoConfig)
	time.Sleep(200 * time.Millisecond)
	clock.Add(2 * time.Hour)
	eventually(t, "clients are dropped after the offline limit", func() bool { return len(peersOf(t, w.Device)) == 0 })
}

// A worker given a new token serves none of its old clients until the
// configuration of its new location arrives.
func TestWorkerRejoinServesNoneUntilConfig(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgx")
	mk := func(tok string) *Worker {
		w := newWorker(t, dir, box, tok)
		w.Device = dev
		w.Applier = &core.Applier{Device: dev, Firewall: firewall.NewManager(noFirewall, quiet)}
		return w
	}
	w := mk(f.token(t))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	eventually(t, "serves the peer", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
	cancel()
	<-done

	f.phase.Store(phaseDown) // joins, but serves no configuration
	w = mk(f.token(t))
	start(t, w)
	eventually(t, "the old clients are dropped", func() bool { return len(peersOf(t, dev)) == 0 })
	f.phase.Store(phaseValid)
	eventually(t, "the new configuration is served", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
	w.mu.Lock()
	pending := w.st.Pending
	w.mu.Unlock()
	if pending {
		t.Fatal("still waiting for the new configuration")
	}
}

// A saved snapshot this worker cannot apply (saved by an earlier version)
// does not keep clients connected past the offline limit.
func TestWorkerInvalidSavedSnapshot(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgy")
	mk := func(tok string) *Worker {
		w := newWorker(t, dir, box, tok)
		w.Device = dev
		w.Applier = &core.Applier{Device: dev, Firewall: firewall.NewManager(noFirewall, quiet)}
		return w
	}
	tok := f.token(t)
	w := mk(tok)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	eventually(t, "serves the peer", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
	cancel()
	<-done
	w.mu.Lock()
	w.st.Snapshot.MTU = 100
	if err := w.save(); err != nil {
		t.Fatal(err)
	}
	w.mu.Unlock()

	f.phase.Store(phaseDown)
	clock := &testClock{now: time.Now()}
	w = mk(tok)
	w.now = clock.Now
	start(t, w)
	time.Sleep(200 * time.Millisecond)
	if !slices.Equal(peersOf(t, dev), []string{f.peer}) {
		t.Fatal("clients dropped before the offline limit")
	}
	clock.Add(2 * time.Hour)
	eventually(t, "clients are dropped after the offline limit", func() bool { return len(peersOf(t, dev)) == 0 })
}

// joinedClient joins a location over the API and returns an HTTP client
// with the worker's identity.
func joinedClient(t *testing.T, m *mainSetup, tok string) *http.Client {
	t.Helper()
	w := newWorker(t, t.TempDir(), newBox(t), tok)
	st, err := w.join(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := newClient(st.MainCert, &Identity{Key: ed25519.NewKeyFromSeed(st.TLSKey), Cert: st.TLSCert})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A database error while a config request waits is not a refusal: the
// worker keeps its clients and asks again.
func TestLongPollDatabaseError(t *testing.T) {
	ctx := context.Background()
	m := newMain(t)
	l := m.location(t, "fra")
	client := joinedClient(t, m, m.token(t, l))
	l, _ = m.svc.Store.GetLocation(ctx, l.ID)
	snap, err := m.svc.LocationSnapshot(ctx, l)
	if err != nil {
		t.Fatal(err)
	}
	m.srv.LongPoll = 10 * time.Second
	got := make(chan int, 1)
	go func() {
		resp, err := client.Get("https://" + m.addr + pathConfig + "?have=" + snap.Hash())
		if err != nil {
			got <- 0
			return
		}
		resp.Body.Close()
		got <- resp.StatusCode
	}()
	time.Sleep(300 * time.Millisecond)
	m.svc.Store.Close()
	_ = m.svc.Sync(ctx) // fails, and tells the waiting request of a change
	select {
	case code := <-got:
		if code != http.StatusInternalServerError {
			t.Fatalf("status %d, want 500", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
}

// Statistics are checked: no zones in endpoints, no handshakes in the
// future; a worker's requests are rate limited.
func TestStatusChecksAndLimits(t *testing.T) {
	m := newMain(t)
	l := m.location(t, "fra")
	a := m.client(t, "a")
	client := joinedClient(t, m, m.token(t, l))
	status := func(peers []peerStat) int {
		t.Helper()
		body, _ := json.Marshal(statusRequest{Version: "0.7.1", Implementation: "mock", Peers: peers})
		resp, err := client.Post("https://"+m.addr+pathStatus, "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	future := time.Now().Add(365 * 24 * time.Hour).Unix()
	if code := status([]peerStat{{PublicKey: a.PublicKey, Endpoint: "[fe80::1%eth0]:51820", Handshake: future, Rx: 5, Tx: 6}}); code != http.StatusNoContent {
		t.Fatalf("status: %d", code)
	}
	st, ok := m.svc.LocationPeerStats(l.ID)[a.PublicKey]
	if !ok || st.Endpoint != "" || st.LatestHandshake.After(time.Now()) {
		t.Fatalf("statistics: %+v %v", st, ok)
	}
	if code := status([]peerStat{{PublicKey: a.PublicKey, Endpoint: "[::ffff:192.0.2.7]:1234", Handshake: time.Now().Unix()}}); code != http.StatusNoContent {
		t.Fatalf("status: %d", code)
	}
	if st := m.svc.LocationPeerStats(l.ID)[a.PublicKey]; st.Endpoint != "192.0.2.7:1234" {
		t.Fatalf("endpoint %q", st.Endpoint)
	}

	m.srv.requests = auth.NewRateLimiter(3)
	limited := false
	for range 10 {
		if status(nil) == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("status reports are not rate limited")
	}
}

// The API's listener bounds the connections of one address.
func TestLimitListener(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Three unverified connections in all, two per address, two per
	// location once verified. Every test connection has one address, so
	// the per-address limit is raised further down.
	ln := newLimitListener(raw, 3, 2, 2)
	defer ln.Close()
	accepted := make(chan *limitConn, 10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c.(*limitConn)
		}
	}()
	dial := func() net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	accept := func() *limitConn {
		t.Helper()
		select {
		case c := <-accepted:
			t.Cleanup(func() { c.Close() })
			return c
		case <-time.After(2 * time.Second):
			t.Fatal("connection not accepted")
			return nil
		}
	}
	closed := func(c net.Conn) bool {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err := c.Read(make([]byte, 1))
		return err != nil && !errors.Is(err, os.ErrDeadlineExceeded)
	}
	gone := func(sc *limitConn) bool {
		ln.mu.Lock()
		defer ln.mu.Unlock()
		return sc.state == connClosed
	}
	c1, c2 := dial(), dial()
	s1, s2 := accept(), accept()
	// A third unverified connection of the address replaces one of the
	// other two, chosen at random; Accept never refuses or waits.
	dial()
	s3 := accept()
	if gone(s1) == gone(s2) {
		t.Fatalf("closed: %t %t, want one of the two", gone(s1), gone(s2))
	}
	if n, _ := ln.counts(); n != 2 {
		t.Fatalf("%d unverified connections, want 2", n)
	}
	live, liveConn, dead := s1, c1, c2
	if gone(s1) {
		live, liveConn, dead = s2, c2, c1
	}
	if !closed(dead) {
		t.Fatal("the replaced connection stayed open")
	}
	// A verified connection no longer counts for its address.
	live.verify("loc")
	if n, per := ln.counts(); n != 1 || per["loc"] != 1 {
		t.Fatalf("counts after verify: %d unverified, %v", n, per)
	}

	// A connection that stays unverified too long is closed.
	ln.mu.Lock()
	ln.ttl = 200 * time.Millisecond
	ln.mu.Unlock()
	slow := dial()
	accept()
	if !closed(slow) {
		t.Fatal("an unverified connection outlived its time")
	}
	ln.mu.Lock()
	ln.ttl, ln.perIP = unverifiedTTL, 10
	ln.mu.Unlock()
	if n, _ := ln.counts(); n != 1 {
		t.Fatalf("%d unverified connections after the time, want 1", n)
	}

	// In all, one of the address with the most makes room for a new one.
	others := []*limitConn{s3}
	for range 4 {
		dial()
		others = append(others, accept())
	}
	closedOnes := 0
	for _, o := range others {
		if gone(o) {
			closedOnes++
		}
	}
	if n, _ := ln.counts(); n != 3 || closedOnes != 2 {
		t.Fatalf("%d unverified connections (want 3), %d of them closed (want 2)", n, closedOnes)
	}
	if gone(live) {
		t.Fatal("a verified connection was closed for unverified ones")
	}

	// A location keeps its newest connections.
	var s4, s7 *limitConn
	for _, o := range others {
		if !gone(o) {
			if s4 == nil {
				s4 = o
			} else {
				s7 = o
			}
		}
	}
	s4.verify("loc")
	s7.verify("loc")
	if !closed(liveConn) {
		t.Fatal("the location's oldest connection stayed open")
	}
	if _, per := ln.counts(); per["loc"] != 2 {
		t.Fatalf("location connections: %v", per)
	}
	// Closing releases the slot once, also when closed twice.
	s7.Close()
	s7.Close()
	if _, per := ln.counts(); per["loc"] != 1 {
		t.Fatalf("location connections after close: %v", per)
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// Connections without a known key, from many addresses, cannot keep a
// worker from connecting: the oldest make room, and one refused with 401
// is closed.
func TestConnectionFloodKeepsWorkersIn(t *testing.T) {
	if testing.Short() {
		t.Skip("opens over a hundred connections")
	}
	m := newMain(t)
	// The real limits, scaled down: over a thousand handshakes at once
	// take longer than the dial timeout on a small CI runner with the race
	// detector, and need more open files than it allows.
	total, perIP := 64, 8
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
	honest := func() error {
		c, err := newClient(st.MainCert, id)
		if err != nil {
			return err
		}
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
	if err := honest(); err != nil {
		t.Fatal(err)
	}

	attacker, _ := NewIdentity(false)
	cfg := &tls.Config{InsecureSkipVerify: true, Certificates: []tls.Certificate{attacker.TLSCertificate()}, MinVersion: tls.VersionTLS13}
	dial := func(ip int) (*tls.Conn, error) {
		d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 1, byte(ip))}, Timeout: 5 * time.Second}
		return tls.DialWithDialer(d, "tcp", addr, cfg)
	}
	// One refused with 401 is closed by the server.
	c, err := dial(1)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(c, "GET /v1/config HTTP/1.1\r\nHost: x\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := br.ReadByte(); resp.StatusCode != http.StatusUnauthorized || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("an unknown key's connection: status %d, still open: %v", resp.StatusCode, err)
	}
	c.Close()

	// Fill every unverified slot with connections that never send a
	// request.
	var mu sync.Mutex
	var held []net.Conn
	var wg sync.WaitGroup
	addrs := total/perIP + 8
	for ip := 2; ip < 2+addrs; ip++ {
		for range perIP {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if c, err := dial(ip); err == nil {
					mu.Lock()
					held = append(held, c)
					mu.Unlock()
				}
			}()
		}
	}
	wg.Wait()
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	if len(held) < total {
		t.Fatalf("only %d connections opened", len(held))
	}
	if err := honest(); err != nil {
		t.Fatalf("a worker could not connect during the flood: %v", err)
	}
}
