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
	"math/rand/v2"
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
	// hold, when set, holds the next configuration request until release
	// is closed, then answers it as the phase was when it came; configs
	// counts the configuration requests.
	hold    atomic.Pointer[heldConfig]
	configs atomic.Int32
	// expires, when set, is when the peer's access expires (Unix seconds).
	expires atomic.Int64
	// ahead is how far its clock is ahead of the test's (nanoseconds).
	ahead atomic.Int64
	// backend is the firewall backend of its snapshots.
	backend string
	// reported is the last report that was taken.
	reported atomic.Pointer[statusRequest]
	// seq holds the highest Seq of the reports of each run: they rise.
	seq sync.Map
	// late answers that there were later reports of this run.
	late atomic.Pointer[string]
}

// heldConfig is a configuration request held on the way: taken is closed
// when it arrives.
type heldConfig struct {
	taken, release chan struct{}
}

func newHeldConfig() *heldConfig {
	return &heldConfig{taken: make(chan struct{}), release: make(chan struct{})}
}

func (f *fakeMain) snapshot(valid bool) *core.Snapshot {
	s := &core.Snapshot{Location: "loc", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"},
		FirewallBackend: f.backend, OfflineLimit: 3600,
		Peers: []core.SnapshotPeer{{ID: "aa", PublicKey: f.peer, AllowedIPs: []string{"10.8.0.2/32"}, ExpiresAt: f.expires.Load()}}}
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
	f := &fakeMain{peer: kp.Public, id: id, backend: firewall.BackendNone}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/join", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, joinResponse{Location: "loc", Name: "loc"})
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) {
		f.configs.Add(1)
		p := f.phase.Load()
		w.Header().Set("Date", time.Now().Add(time.Duration(f.ahead.Load())).UTC().Format(http.TimeFormat))
		if h := f.hold.Swap(nil); h != nil {
			close(h.taken)
			<-h.release
		}
		switch p {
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
		if req, err := readStatus(r.Body, 10); err != nil {
			t.Errorf("a report that cannot be read: %v", err)
		} else {
			if last, _ := f.seq.Swap(req.Run, req.Seq); req.Run == "" || req.Seq < 1 || last != nil && last.(int64) >= req.Seq {
				t.Errorf("run %q: report %d after %v", req.Run, req.Seq, last)
			}
			f.reported.Store(req)
			if run := f.late.Load(); run != nil && *run == req.Run {
				writeJSON(w, http.StatusConflict, errorResponse{"there was a later report"})
				return
			}
		}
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
		w.Applier = &core.Applier{Device: dev, Firewall: firewall.NewManager(firewall.NewMemoryRunner(), quiet)}
		return w
	}
	w := mk(f.token(t))
	kill := killedOnStop(w)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	eventually(t, "serves the peer", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
	kill()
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
// serves nobody, within the offline limit too: the clients an earlier run
// left on the interface are disconnected at once, and again at every
// forced pass, until a configuration it can apply arrives.
func TestWorkerInvalidSavedSnapshot(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgy")
	mk := func(tok string) *Worker {
		w := newWorker(t, dir, box, tok)
		w.Device = dev
		w.Applier = &core.Applier{Device: dev, Firewall: firewall.NewManager(firewall.NewMemoryRunner(), quiet)}
		return w
	}
	tok := f.token(t)
	w := mk(tok)
	kill := killedOnStop(w)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	eventually(t, "serves the peer", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
	kill()
	cancel()
	<-done
	w.mu.Lock()
	w.st.Snapshot.MTU = 100
	if err := w.save(); err != nil {
		t.Fatal(err)
	}
	w.mu.Unlock()

	f.phase.Store(phaseDown)
	w = mk(tok)
	w.tick = 20 * time.Millisecond
	start(t, w)
	eventually(t, "clients are dropped within the offline limit", func() bool { return len(peersOf(t, dev)) == 0 })
	addPeer(t, dev)
	eventually(t, "a peer added since is dropped at a forced pass", func() bool { return len(peersOf(t, dev)) == 0 })
	if err := w.Health(); err == nil {
		t.Fatal("no error reported")
	}
	f.phase.Store(phaseValid)
	eventually(t, "a valid configuration is served", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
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

// A worker's handshakes are told by the main server's clock, by which it says
// since when a client is its owner's.
func TestWorkerClockDiffers(t *testing.T) {
	m := newMain(t)
	l := m.location(t, "fra")
	a := m.client(t, "a")
	client := joinedClient(t, m, m.token(t, l))
	for _, ahead := range []int64{-3600, 0, 2, 3600} {
		now := time.Now().Unix()
		body, _ := json.Marshal(statusRequest{Version: "0.11.1", Implementation: "mock", Time: now + ahead,
			Peers: []peerStat{{PublicKey: a.PublicKey, Endpoint: "192.0.2.7:1234", Handshake: now + ahead - 60}}})
		resp, err := client.Post("https://"+m.addr+pathStatus, "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		st := m.svc.LocationPeerStats(l.ID)[a.PublicKey]
		if d := st.LatestHandshake.Unix() - (now - 60); d < 0 || d > 5 {
			t.Errorf("%d s ahead: a handshake is off by %d s", ahead, d)
		}
	}
}

// A report that comes after a later one of its run is told apart.
func TestStatusLate(t *testing.T) {
	m := newMain(t)
	client := joinedClient(t, m, m.token(t, m.location(t, "fra")))
	for _, x := range []struct {
		run       string
		seq, code int
	}{{"a", 5, 204}, {"a", 6, 204}, {"a", 5, 409}, {"a", 6, 409}, {"b", 1, 204}, {"a", 7, 204}, {"b", 1, 409}, {"b", 2, 204}} {
		resp, err := client.Post("https://"+m.addr+pathStatus, "application/json", strings.NewReader(fmt.Sprintf(`{"version":"0.14.4","implementation":"mock","run":%q,"seq":%d}`, x.run, x.seq)))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != x.code {
			t.Errorf("report %d of %s: %s, want %d", x.seq, x.run, resp.Status, x.code)
		}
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
	// Three unverified connections in all, two per location once
	// verified.
	ln := newLimitListener(raw, 3, 2)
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
	var clients []net.Conn
	var servers []*limitConn
	for range 3 {
		clients = append(clients, dial())
		servers = append(servers, accept())
	}
	// A fourth replaces one of the three; Accept never refuses or waits.
	dial()
	s4 := accept()
	var live []*limitConn
	for i, sc := range servers {
		if gone(sc) {
			if !closed(clients[i]) {
				t.Fatal("the replaced connection stayed open")
			}
		} else {
			live = append(live, sc)
		}
	}
	if len(live) != 2 || gone(s4) {
		t.Fatalf("%d of the first three left, the new one closed: %t", len(live), gone(s4))
	}
	if n, _ := ln.counts(); n != 3 {
		t.Fatalf("%d unverified connections, want 3", n)
	}
	// A verified connection no longer counts as unverified.
	first := live[0]
	first.verify("loc")
	if n, per := ln.counts(); n != 2 || per["loc"] != 1 {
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
	ln.ttl = unverifiedTTL
	ln.mu.Unlock()
	if n, _ := ln.counts(); n != 2 {
		t.Fatalf("%d unverified connections after the time, want 2", n)
	}
	// Unverified connections never push out verified ones.
	for range 5 {
		dial()
		accept()
	}
	if n, _ := ln.counts(); n != 3 || gone(first) {
		t.Fatalf("%d unverified connections (want 3), the verified one closed: %t", n, gone(first))
	}

	// A location keeps its newest connections.
	dial()
	s5 := accept()
	s5.verify("loc")
	dial()
	s6 := accept()
	s6.verify("loc")
	if gone(s5) || gone(s6) {
		t.Fatal("a verified connection was closed for an unverified one")
	}
	if !gone(first) {
		t.Fatal("the location's oldest connection stayed open")
	}
	if _, per := ln.counts(); per["loc"] != 2 {
		t.Fatalf("location connections: %v", per)
	}
	// Closing releases the slot once, also when closed twice.
	s6.Close()
	s6.Close()
	if _, per := ln.counts(); per["loc"] != 1 {
		t.Fatalf("location connections after close: %v", per)
	}
}

// fakeConn is a connection from addr, for tests of the listener's
// bookkeeping.
type fakeConn struct {
	net.Conn
	addr net.Addr
}

func (c fakeConn) RemoteAddr() net.Addr { return c.addr }
func (c fakeConn) Close() error         { return nil }

// chanListener hands out the connections sent on its channel.
type chanListener struct {
	net.Listener
	c chan net.Conn
}

func (l chanListener) Accept() (net.Conn, error) { return <-l.c, nil }

// fakePort numbers the ports of fake connections: connections from one
// address come from different ports, as real ones do.
var fakePort atomic.Int32

func fakeFrom(ip string) net.Conn {
	return fakeConn{addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 1024 + int(fakePort.Add(1)%60000)}}
}

// The connection closed for a new one comes almost always from the
// addresses that hold the most, and never more often than one picked at
// random from all: no flood, from a few addresses or from many, makes a
// worker's new connection the likely one.
func TestLimitListenerVictim(t *testing.T) {
	victimOf := func(flood map[string]int, worker string) float64 {
		l := newLimitListener(nil, 1<<20, 8)
		l.ttl = time.Hour
		ch := make(chan net.Conn, 1)
		l.Listener = chanListener{c: ch}
		for ip, n := range flood {
			for range n {
				ch <- fakeFrom(ip)
				l.Accept()
			}
		}
		ch <- fakeFrom(worker)
		c, _ := l.Accept()
		w := c.(*limitConn)
		hits := 0
		const rounds = 200_000
		l.mu.Lock()
		for range rounds {
			if l.victim() == w {
				hits++
			}
		}
		l.mu.Unlock()
		return float64(hits) / rounds
	}
	few := map[string]int{"192.0.2.1": 500, "192.0.2.2": 500}
	if p := victimOf(few, "198.51.100.7"); p > 0.0001 {
		t.Errorf("a flood from two addresses closes the worker's connection with p=%.5f", p)
	}
	many := map[string]int{}
	for i := range 1000 {
		many[fmt.Sprintf("10.%d.%d.1", i/256, i%256)] = 1
	}
	if p, uniform := victimOf(many, "198.51.100.7"), 1.0/1001; p > 1.5*uniform {
		t.Errorf("a flood from many addresses closes the worker's connection with p=%.5f, more than %.5f", p, uniform)
	}
	// A host at the worker's own address, holding many connections.
	same := map[string]int{"198.51.100.7": 1000}
	if p, uniform := victimOf(same, "198.51.100.7"), 1.0/1001; p > 1.5*uniform {
		t.Errorf("a host at the worker's address closes its connection with p=%.5f, more than %.5f", p, uniform)
	}
	// The same host making its address the busiest by a little, with the
	// rest of the limit held from other addresses.
	mixed := map[string]int{"198.51.100.7": 2}
	for i := range 999 {
		mixed[fmt.Sprintf("10.%d.%d.1", i/256, i%256)] = 1
	}
	if p, uniform := victimOf(mixed, "198.51.100.7"), 1.0/1002; p > 3*uniform {
		t.Errorf("a host at the worker's address, among a flood, closes its connection with p=%.5f, more than %.5f", p, 3*uniform)
	}
}

// A full listener does not make Accept wait: a connection over the limit
// replaces one at once, so a flood that keeps the limit full cannot leave
// a worker's connection waiting in the kernel's queue behind its own.
func TestLimitListenerAcceptNeverWaits(t *testing.T) {
	const total, replace = 128, 2000
	l := newLimitListener(nil, total, 8)
	l.ttl = time.Hour
	ch := make(chan net.Conn, total+replace)
	l.Listener = chanListener{c: ch}
	for i := range total + replace {
		ch <- fakeFrom(fmt.Sprintf("10.0.%d.%d", i/256, i%256))
	}
	done := make(chan time.Duration, 1)
	go func() {
		for range total {
			l.Accept()
		}
		start := time.Now()
		for range replace {
			l.Accept()
		}
		done <- time.Since(start)
	}()
	select {
	case d := <-done:
		// Microseconds each: a wait of a millisecond per connection takes
		// two seconds.
		if d > time.Second {
			t.Fatalf("%d connections over the limit took %v to accept", replace, d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Accept waits while the listener is full")
	}
}

// The listener's bookkeeping stays consistent whatever happens to its
// connections, in any order, also concurrently.
func TestLimitListenerBookkeeping(t *testing.T) {
	l := newLimitListener(nil, 16, 2)
	l.ttl = time.Millisecond
	ch := make(chan net.Conn, 1)
	l.Listener = chanListener{c: ch}
	check := func() {
		t.Helper()
		l.mu.Lock()
		defer l.mu.Unlock()
		n := 0
		for key, same := range l.byAddr {
			if len(same) == 0 {
				t.Fatalf("empty list for %s", key)
			}
			for i, c := range same {
				if c.addrIdx != i || c.key != key || c.state != connUnverified || l.unverified[c.idx] != c {
					t.Fatalf("connection %d of %s misplaced", i, key)
				}
			}
			n += len(same)
		}
		if n != len(l.unverified) || n > l.total {
			t.Fatalf("%d unverified by address, %d in all (limit %d)", n, len(l.unverified), l.total)
		}
		for loc, ll := range l.locations {
			if ll.Len() == 0 || ll.Len() > l.perLocation {
				t.Fatalf("%d connections for %s", ll.Len(), loc)
			}
		}
	}
	var mu sync.Mutex
	var conns []*limitConn
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := rand.New(rand.NewPCG(uint64(g), 1))
			for range 5000 {
				mu.Lock()
				var c *limitConn
				if len(conns) > 0 {
					c = conns[r.IntN(len(conns))]
				}
				mu.Unlock()
				switch op := r.IntN(4); {
				case op == 0 || c == nil:
					ch <- fakeFrom(fmt.Sprintf("192.0.2.%d", r.IntN(4)))
					nc, _ := l.Accept()
					mu.Lock()
					conns = append(conns, nc.(*limitConn))
					if len(conns) > 64 {
						conns = conns[1:]
					}
					mu.Unlock()
				case op == 1:
					c.verify(fmt.Sprintf("loc%d", r.IntN(3)))
				case op == 2:
					c.Close()
				default:
					c.expire()
				}
			}
		}()
	}
	wg.Wait()
	time.Sleep(10 * time.Millisecond) // timers fire
	check()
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
	total, perAddr := 64, 8
	m.srv.conns = [2]int{total, maxConnsPerLocation}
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

	// A closed connection leaves the count only once its server goroutine
	// gets there, which can take a while on a loaded runner. Start the
	// flood from none: every connection over the limit then replaces one
	// of the flood's, so it fills the slots exactly.
	ln := m.srv.limit.Load()
	eventually(t, "the closed connections to leave the count", func() bool {
		n, _ := ln.counts()
		return n == 0
	})

	// Fill every unverified slot with connections that never send a
	// request.
	var mu sync.Mutex
	var held []net.Conn
	var wg sync.WaitGroup
	addrs := total/perAddr + 8
	for ip := 2; ip < 2+addrs; ip++ {
		for range perAddr {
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
	if n, _ := ln.counts(); n != total {
		t.Fatalf("%d unverified connections after the flood, want %d", n, total)
	}
	if err := honest(); err != nil {
		t.Fatalf("a worker could not connect during the flood: %v", err)
	}
}
