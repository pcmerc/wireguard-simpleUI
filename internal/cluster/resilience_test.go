package cluster

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// sharedDev returns a constructor of workers that share one device, as
// successive processes share the kernel interface.
func sharedDev(t *testing.T, dir string, box *secure.Box, dev wg.Device) func(tok string) *Worker {
	return func(tok string) *Worker {
		w := newWorker(t, dir, box, tok)
		w.Device = dev
		w.Applier = &core.Applier{Device: dev, Firewall: firewall.NewManager(firewall.NewMemoryRunner(), quiet)}
		return w
	}
}

// keepDev is a device whose peers stay once keep is set, as when the
// process is killed: it never disconnects them.
type keepDev struct {
	wg.Device
	keep atomic.Bool
}

func (d *keepDev) ClearPeers(ctx context.Context) error {
	if d.keep.Load() {
		return nil
	}
	return d.Device.ClearPeers(ctx)
}

// killedOnStop makes the next stop of w leave its peers on the interface,
// as a kill or the stop of an earlier version does; call the result just
// before stopping it.
func killedOnStop(w *Worker) func() {
	d := &keepDev{Device: w.Device}
	w.Device, w.Applier.Device = d, d
	return func() { d.keep.Store(true) }
}

// runUntilServing runs w until it serves peer, then stops it, leaving the
// peer on the interface as a kill would.
func runUntilServing(t *testing.T, w *Worker, dev wg.Device, peer string) {
	t.Helper()
	kill := killedOnStop(w)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	eventually(t, "serves the peer", func() bool { return slices.Equal(peersOf(t, dev), []string{peer}) })
	kill()
	cancel()
	<-done
}

// A worker restarted with a new token serves none of its old clients while
// it cannot join.
func TestWorkerNewTokenServesNoneWhileJoining(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgj")
	mk := sharedDev(t, dir, box, dev)
	runUntilServing(t, mk(f.token(t)), dev, f.peer)

	// A new token for a main server that cannot be reached, well within
	// the offline limit.
	tok, err := EncodeToken(freeAddr(t), secure.RandomBytes(32), f.id.Cert)
	if err != nil {
		t.Fatal(err)
	}
	w := mk(tok)
	start(t, w)
	eventually(t, "serves none while joining", func() bool { return len(peersOf(t, dev)) == 0 })
}

// A worker that cannot save its state at start stops without clients.
func TestWorkerSaveFailureAtStartDropsClients(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgs")
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	runUntilServing(t, mk(tok), dev, f.peer)

	f.phase.Store(phaseDown)
	// Make the atomic save fail (as on a full or read-only disk).
	if err := os.Mkdir(filepath.Join(dir, StateFile+".tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	w := mk(tok)
	if err := w.Run(context.Background()); err == nil {
		t.Fatal("Run did not fail")
	}
	if got := peersOf(t, dev); len(got) != 0 {
		t.Errorf("Run failed and left the interface serving %v", got)
	}
}

// Restarted with the same token after the offline limit, a worker drops
// its clients at once.
func TestWorkerRestartPastOfflineLimitDrops(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgc")
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	runUntilServing(t, mk(tok), dev, f.peer)
	f.phase.Store(phaseDown)
	clock := &testClock{now: time.Now().Add(2 * time.Hour)}
	w := mk(tok)
	w.now = clock.Now
	start(t, w)
	eventually(t, "dropped", func() bool { return len(peersOf(t, dev)) == 0 })
}

// unmanagedDev is a device whose interface is managed elsewhere: Down does
// nothing, as with WGSUI_WG_MANAGE_INTERFACE=false.
type unmanagedDev struct{ wg.Device }

func (unmanagedDev) Down(context.Context) error { return nil }

// A worker that must stop serving with a saved snapshot it cannot apply
// disconnects the clients of an interface it does not manage.
func TestWorkerDropsPeersOfUnmanagedInterface(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := unmanagedDev{mockDevice(t, "wgu")}
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	w := mk(tok)
	runUntilServing(t, w, dev, f.peer)
	w.mu.Lock()
	w.st.Snapshot.MTU = 100 // a saved snapshot this version cannot apply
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
	clock.Add(2 * time.Hour)
	time.Sleep(time.Second)
	if got := peersOf(t, dev); len(got) != 0 {
		t.Errorf("past the offline limit the interface still serves %v", got)
	}
}

// A persistent error applying the configuration is retried by the
// watchdog, not after every status report.
func TestWorkerApplyErrorNoLoop(t *testing.T) {
	id, _ := NewIdentity(true)
	kp, _ := wg.GenerateKeyPair()
	snap := &core.Snapshot{Location: "loc", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"},
		FirewallBackend: firewall.BackendNFTables, OfflineLimit: 3600,
		Peers: []core.SnapshotPeer{{ID: "aa", PublicKey: kp.Public, AllowedIPs: []string{"10.8.0.2/32"}}}}
	var reports atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/join", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, joinResponse{Location: "loc", Name: "loc"})
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("have") == snap.Hash() {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSON(w, http.StatusOK, configResponse{Hash: snap.Hash(), Snapshot: snap})
	})
	mux.HandleFunc("POST /v1/status", func(w http.ResponseWriter, r *http.Request) {
		reports.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = TLSConfig(id)
	ts.StartTLS()
	defer ts.Close()
	tok, _ := EncodeToken(strings.TrimPrefix(ts.URL, "https://"), secure.RandomBytes(32), id.Cert)
	var fwRuns atomic.Int64
	failing := func(context.Context, string, string, ...string) (string, error) {
		fwRuns.Add(1)
		return "", errors.New("nft: broken")
	}
	w := newWorker(t, t.TempDir(), newBox(t), tok)
	w.Applier = &core.Applier{Device: w.Device, Firewall: firewall.NewManager(failing, quiet)}
	w.StatsInterval = 10 * time.Second // production values
	w.tick = 30 * time.Second
	start(t, w)
	time.Sleep(2 * time.Second)
	n := reports.Load()
	if n > 5 || fwRuns.Load() > 5 {
		t.Errorf("%d status reports and %d firewall runs in 2s", n, fwRuns.Load())
	}
}

// v6FailDev refuses IPv6 interface addresses, as a host with IPv6 turned
// off does.
type v6FailDev struct{ wg.Device }

func (d v6FailDev) Up(ctx context.Context, addrs []netip.Prefix, mtu int) error {
	for _, a := range addrs {
		if a.Addr().Is6() {
			return errors.New("ip address add: RTNETLINK answers: Permission denied")
		}
	}
	return d.Device.Up(ctx, addrs, mtu)
}

// When the interface cannot be brought up, clients the configuration no
// longer has are still removed, and a removed worker drops all of them.
func TestWorkerUpFailureRemovesClients(t *testing.T) {
	id, _ := NewIdentity(true)
	x, _ := wg.GenerateKeyPair()
	y, _ := wg.GenerateKeyPair()
	mk := func(v6 bool, peers ...string) *core.Snapshot {
		s := &core.Snapshot{Location: "loc", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"},
			FirewallBackend: firewall.BackendNone, OfflineLimit: 3600, Peers: []core.SnapshotPeer{}}
		if v6 {
			s.Addresses = append(s.Addresses, "fd00::1/64")
		}
		for i, p := range peers {
			s.Peers = append(s.Peers, core.SnapshotPeer{ID: fmt.Sprintf("a%d", i), PublicKey: p, AllowedIPs: []string{fmt.Sprintf("10.8.0.%d/32", i+2)}})
		}
		return s
	}
	var cur atomic.Pointer[core.Snapshot]
	var refuse atomic.Bool
	cur.Store(mk(false, x.Public, y.Public))
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/join", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, joinResponse{Location: "loc", Name: "loc"})
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) {
		if refuse.Load() {
			writeJSON(w, http.StatusUnauthorized, errorResponse{"removed"})
			return
		}
		s := cur.Load()
		if r.URL.Query().Get("have") == s.Hash() {
			time.Sleep(100 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSON(w, http.StatusOK, configResponse{Hash: s.Hash(), Snapshot: s})
	})
	mux.HandleFunc("POST /v1/status", func(w http.ResponseWriter, r *http.Request) {
		if refuse.Load() {
			writeJSON(w, http.StatusUnauthorized, errorResponse{"removed"})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = TLSConfig(id)
	ts.StartTLS()
	defer ts.Close()
	tok, _ := EncodeToken(strings.TrimPrefix(ts.URL, "https://"), secure.RandomBytes(32), id.Cert)
	w := newWorker(t, t.TempDir(), newBox(t), tok)
	dev := v6FailDev{w.Device}
	w.Device = dev
	w.Applier = &core.Applier{Device: dev, Firewall: firewall.NewManager(firewall.NewMemoryRunner(), quiet)}
	start(t, w)
	eventually(t, "serves x and y", func() bool { return len(peersOf(t, dev)) == 2 })
	// The admin revokes y and adds an IPv6 subnet.
	cur.Store(mk(true, x.Public))
	time.Sleep(time.Second)
	if w.Health() == nil {
		t.Error("the failure to bring the interface up is not reported")
	}
	if got := peersOf(t, dev); slices.Contains(got, y.Public) || !slices.Contains(got, x.Public) {
		t.Errorf("after the change, the interface serves %v", got)
	}
	// The location is deleted: the worker is refused.
	refuse.Store(true)
	time.Sleep(time.Second)
	w.mu.Lock()
	revoked := w.st.Revoked
	w.mu.Unlock()
	if got := peersOf(t, dev); !revoked || len(got) != 0 {
		t.Errorf("removed worker (revoked %v) serves %d clients", revoked, len(got))
	}
}

// A status report of a worker replaced while it was sent is refused.
func TestStatusOfReplacedWorkerRefused(t *testing.T) {
	ctx := context.Background()
	m := newMain(t)
	l := m.location(t, "fra")
	a := m.client(t, "a")
	old := joinedClient(t, m, m.token(t, l))
	pr, pw := io.Pipe()
	got := make(chan int, 1)
	go func() {
		resp, err := old.Post("https://"+m.addr+pathStatus, "application/json", pr)
		if err != nil {
			got <- 0
			return
		}
		resp.Body.Close()
		got <- resp.StatusCode
	}()
	body := fmt.Sprintf(`{"version":"0.0.1-replaced","implementation":"mock","applied":"","peers":[{"public_key":%q,"endpoint":"198.51.100.66:1","handshake":%d,"rx":999999,"tx":999999}]}`, a.PublicKey, time.Now().Unix())
	io.WriteString(pw, body[:10])
	time.Sleep(200 * time.Millisecond)
	// The location gets a new worker (the old one was, say, stolen).
	_ = joinedClient(t, m, m.token(t, l))
	cur, _ := m.svc.Store.GetLocation(ctx, l.ID)
	if _, ok := m.svc.LocationStatusOf(l.ID); ok {
		t.Fatal("join did not reset the status")
	}
	io.WriteString(pw, body[10:])
	pw.Close()
	if code := <-got; code != http.StatusUnauthorized {
		t.Errorf("the replaced worker's report: %d", code)
	}
	st, ok := m.svc.LocationStatusOf(l.ID)
	cur2, _ := m.svc.Store.GetLocation(ctx, l.ID)
	if (ok && st.Version == "0.0.1-replaced") || cur2.AppVersion != cur.AppVersion {
		t.Errorf("the replaced worker's report was taken: %+v, version %q", st, cur2.AppVersion)
	}
}

// monoClock is a test monotonic clock.
type monoClock struct{ d atomic.Int64 }

func (c *monoClock) Now() time.Duration  { return time.Duration(c.d.Load()) }
func (c *monoClock) Add(d time.Duration) { c.d.Add(int64(d)) }

// A wall clock set back does not extend the offline limit: the time since
// the last configuration is also measured on the monotonic clock.
func TestWorkerOfflineLimitMonotonic(t *testing.T) {
	f := newFakeMain(t)
	w := newWorker(t, t.TempDir(), newBox(t), f.token(t))
	clock := &testClock{now: time.Now()}
	mono := &monoClock{}
	w.now, w.mono = clock.Now, mono.Now
	start(t, w)
	eventually(t, "serves the peer", func() bool { return slices.Equal(peersOf(t, w.Device), []string{f.peer}) })
	f.phase.Store(phaseDown)
	time.Sleep(300 * time.Millisecond)
	// The clock was a year ahead and is corrected, then 2h pass without
	// the configuration; the limit is 1h.
	clock.Add(-365 * 24 * time.Hour)
	clock.Add(2 * time.Hour)
	mono.Add(2 * time.Hour)
	eventually(t, "drops the peer", func() bool { return len(peersOf(t, w.Device)) == 0 })
}

// A saved last contact in the future counts as unknown: the worker serves
// no clients until it has its configuration again.
func TestWorkerFutureContactServesNone(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgf")
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	w := mk(tok)
	runUntilServing(t, w, dev, f.peer)
	w.mu.Lock()
	w.st.LastContact = time.Now().Add(365 * 24 * time.Hour).Unix()
	if err := w.save(); err != nil {
		t.Fatal(err)
	}
	w.mu.Unlock()
	f.phase.Store(phaseDown)
	start(t, mk(tok))
	eventually(t, "serves none", func() bool { return len(peersOf(t, dev)) == 0 })
	f.phase.Store(phaseValid)
	eventually(t, "serves again with its configuration", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
}

// Nor does one that has no secret key to read it with.
func TestWorkerWithoutKeyDropsClients(t *testing.T) {
	f := newFakeMain(t)
	dir := t.TempDir()
	dev := mockDevice(t, "wgr")
	mk := sharedDev(t, dir, newBox(t), dev)
	runUntilServing(t, mk(f.token(t)), dev, f.peer)
	before, err := os.ReadFile(filepath.Join(dir, StateFile))
	if err != nil {
		t.Fatal(err)
	}
	w := mk(f.token(t))
	w.Box, w.KeyErr = nil, errors.New("no key")
	if err := w.Run(context.Background()); !errors.Is(err, w.KeyErr) {
		t.Fatalf("Run: %v", err)
	}
	if got := peersOf(t, dev); len(got) != 0 {
		t.Errorf("left the interface serving %v", got)
	}
	if after, err := os.ReadFile(filepath.Join(dir, StateFile)); err != nil || !slices.Equal(after, before) {
		t.Errorf("the state changed (%v)", err)
	}
}

// A worker whose state cannot be read stops without clients.
func TestWorkerUnreadableStateDropsClients(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgr")
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	runUntilServing(t, mk(tok), dev, f.peer)
	if err := os.WriteFile(filepath.Join(dir, StateFile), []byte("damaged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mk(tok).Run(context.Background()); err == nil {
		t.Fatal("Run did not fail")
	}
	if got := peersOf(t, dev); len(got) != 0 {
		t.Errorf("Run failed and left the interface serving %v", got)
	}
}

// busyPortDev is a device on a host where UDP port busy is taken by another
// program: the kernel refuses `wg syncconf` with EADDRINUSE before it
// touches any peer (wg_set_device sets the port first and bails out).
// The same happens to cliDevice.Sync when its run directory cannot be
// written (disk full, read-only): it fails before running wg at all.
type busyPortDev struct {
	wg.Device
	busy int
}

func (d busyPortDev) Sync(ctx context.Context, cfg wg.DeviceConfig) error {
	if cfg.ListenPort == d.busy {
		return errors.New("wg syncconf wg1: exit status 1: Unable to modify interface: Address already in use")
	}
	return d.Device.Sync(ctx, cfg)
}

func TestWorkerSyncFailureDisconnects(t *testing.T) {
	id, _ := NewIdentity(true)
	x, _ := wg.GenerateKeyPair()
	y, _ := wg.GenerateKeyPair()
	mk := func(port int, withY bool) *core.Snapshot {
		s := &core.Snapshot{Location: "loc", Enabled: true, ListenPort: port, Addresses: []string{"10.8.0.1/24"},
			FirewallBackend: firewall.BackendNFTables, OfflineLimit: 3600,
			Peers: []core.SnapshotPeer{{ID: "a0", PublicKey: x.Public, AllowedIPs: []string{"10.8.0.2/32"}}}}
		if withY {
			// y is a filtered client: it may only reach 192.0.2.10:443.
			s.Peers = append(s.Peers, core.SnapshotPeer{ID: "b1", PublicKey: y.Public, AllowedIPs: []string{"10.8.0.3/32"},
				Filter: true, Allow: []string{"192.0.2.10/32 tcp 443"}})
		}
		return s
	}
	var cur atomic.Pointer[core.Snapshot]
	var refuse atomic.Bool
	cur.Store(mk(51820, true))
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/join", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, joinResponse{Location: "loc", Name: "loc"})
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) {
		if refuse.Load() {
			writeJSON(w, http.StatusUnauthorized, errorResponse{"removed"})
			return
		}
		s := cur.Load()
		if r.URL.Query().Get("have") == s.Hash() {
			time.Sleep(100 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSON(w, http.StatusOK, configResponse{Hash: s.Hash(), Snapshot: s})
	})
	mux.HandleFunc("POST /v1/status", func(w http.ResponseWriter, r *http.Request) {
		if refuse.Load() {
			writeJSON(w, http.StatusUnauthorized, errorResponse{"removed"})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = TLSConfig(id)
	ts.StartTLS()
	defer ts.Close()
	tok, _ := EncodeToken(strings.TrimPrefix(ts.URL, "https://"), secure.RandomBytes(32), id.Cert)

	// Record the rule set the worker applies last.
	var mu sync.Mutex
	var lastRules string
	runner := func(_ context.Context, stdin, name string, args ...string) (string, error) {
		if name == "nft" && stdin != "" && !strings.Contains(stdin, "_limits") { // not the speeds
			mu.Lock()
			lastRules = stdin
			mu.Unlock()
		}
		return "", nil
	}
	rules := func() string { mu.Lock(); defer mu.Unlock(); return lastRules }

	w := newWorker(t, t.TempDir(), newBox(t), tok)
	dev := busyPortDev{Device: w.Device, busy: 5353}
	w.Device = dev
	w.Applier = &core.Applier{Device: dev, Firewall: firewall.NewManager(runner, quiet)}
	start(t, w)
	eventually(t, "serves x and y", func() bool { return len(peersOf(t, dev)) == 2 })
	if !strings.Contains(rules(), `comment "wgsui-b1"`) {
		t.Fatalf("y's filter rules are not applied:\n%s", rules())
	}

	// The admin revokes y and moves the location to a port that is taken
	// on the worker host.
	cur.Store(mk(5353, false))
	time.Sleep(time.Second)
	got := peersOf(t, dev)
	yFiltered := strings.Contains(rules(), `comment "wgsui-b1"`)
	if slices.Contains(got, y.Public) && !yFiltered {
		t.Errorf("revoked filtered client y is still connected without its filter rules")
	}
	if !slices.Contains(got, x.Public) {
		t.Errorf("client x was disconnected although its rules are active")
	}

	// The location is deleted: the main server refuses the worker.
	refuse.Store(true)
	time.Sleep(time.Second)
	w.mu.Lock()
	revoked, serving := w.st.Revoked, w.serving
	w.mu.Unlock()
	got = peersOf(t, dev)
	if !revoked || serving || len(got) != 0 {
		t.Errorf("after the location was deleted: revoked=%v serving=%v, %d clients connected", revoked, serving, len(got))
	}
}

// After a restart without the main server, the offline limit still counts
// on the monotonic clock from the saved last contact.
func TestWorkerRestartOfflineLimitMonotonic(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgm")
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	runUntilServing(t, mk(tok), dev, f.peer) // limit: 1h

	// The worker restarts while the main server is down.
	f.phase.Store(phaseDown)
	clock := &testClock{now: time.Now()}
	mono := &monoClock{}
	w := mk(tok)
	w.now, w.mono = clock.Now, mono.Now
	start(t, w)
	time.Sleep(300 * time.Millisecond)
	if !slices.Equal(peersOf(t, dev), []string{f.peer}) {
		t.Fatal("not serving within the limit")
	}
	// 50 minutes pass, then NTP steps the clock back a day (it was ahead),
	// then 2 more hours pass: 2h50m without configuration, limit 1h.
	clock.Add(50 * time.Minute)
	mono.Add(50 * time.Minute)
	clock.Add(-24 * time.Hour)
	clock.Add(2 * time.Hour)
	mono.Add(2 * time.Hour)
	eventually(t, "the restarted worker drops its clients after 2h50m without configuration (limit 1h), the clock set back", func() bool {
		return len(peersOf(t, dev)) == 0
	})
}

// A refusal that could not be saved is saved once the disk recovers, so a
// removed worker does not serve again after a restart.
func TestWorkerRevokedSavedLater(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgv")
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	w := mk(tok)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	eventually(t, "serves the peer", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })

	// The disk is briefly unwritable when the location is deleted.
	tmp := filepath.Join(dir, StateFile+".tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	f.phase.Store(phaseRefuse)
	eventually(t, "the removed worker drops its clients", func() bool { return len(peersOf(t, dev)) == 0 })
	// Both loops see the refusal while the disk cannot be written.
	time.Sleep(500 * time.Millisecond)
	// The disk recovers; the worker keeps being refused for a while.
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // ~20 watchdog ticks, several refusals
	cancel()
	<-done

	// Restart (reboot, upgrade) while the main server cannot be reached.
	if st, err := w.load(); err != nil || !st.Revoked {
		t.Fatalf("not saved as revoked after the disk recovered (%v)", err)
	}
	f.phase.Store(phaseDown)
	w2 := mk(tok)
	start(t, w2)
	time.Sleep(500 * time.Millisecond)
	if got := peersOf(t, dev); len(got) != 0 {
		t.Errorf("a worker the main server removed serves %d clients again after a restart ", len(got))
	}
}

// When something else on its host removes the firewall rules, a worker
// applies them again, with or without the main server.
func TestWorkerRestoresRules(t *testing.T) {
	f := newFakeMain(t)
	f.backend = firewall.BackendNFTables
	w := newWorker(t, t.TempDir(), newBox(t), f.token(t))
	var mu sync.Mutex
	there, loads := false, 0
	mem := firewall.NewMemoryRunner()
	w.Applier = &core.Applier{Device: w.Device, Firewall: firewall.NewManager(func(ctx context.Context, stdin, name string, args ...string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if name == "nft" && stdin != "" {
			there, loads = true, loads+1
		}
		if !there {
			return "", errors.New("no such table")
		}
		return mem(ctx, stdin, name, args...)
	}, quiet)}
	w.tick, w.resumeCheck, w.rulesCheck = time.Hour, 20*time.Millisecond, 20*time.Millisecond
	start(t, w)
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, w.Device), []string{f.peer}) })
	f.phase.Store(phaseDown)
	time.Sleep(500 * time.Millisecond)
	mu.Lock()
	before := loads
	there = false
	mu.Unlock()
	eventually(t, "the rules are back", func() bool { mu.Lock(); defer mu.Unlock(); return there })
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if loads != before+1 {
		t.Errorf("loaded %d times", loads-before)
	}
}
