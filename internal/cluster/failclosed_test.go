package cluster

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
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
	ln := newLimitListener(raw, 4, 2)
	defer ln.Close()
	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c1, c2, c3 := dial(), dial(), dial()
	defer c1.Close()
	defer c2.Close()
	defer c3.Close()
	var got []net.Conn
	for range 2 {
		select {
		case c := <-accepted:
			got = append(got, c)
		case <-time.After(2 * time.Second):
			t.Fatal("connection not accepted")
		}
	}
	// The third connection of the address is closed at once.
	c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c3.Read(make([]byte, 1)); err == nil {
		t.Fatal("a third connection of one address stayed open")
	}
	select {
	case <-accepted:
		t.Fatal("a third connection of one address was accepted")
	default:
	}
	// Once one closes, the address may connect again.
	got[0].Close()
	c4 := dial()
	defer c4.Close()
	select {
	case c := <-accepted:
		c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("no connection accepted after one closed")
	}
	got[1].Close()
}
