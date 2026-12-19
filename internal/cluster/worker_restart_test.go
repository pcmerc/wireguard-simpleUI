package cluster

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// mutableMain is a scripted main server whose snapshot can change.
type mutableMain struct {
	cur  atomic.Pointer[core.Snapshot]
	down atomic.Bool
	addr string
	id   *Identity
}

func newMutableMain(t *testing.T, s *core.Snapshot) *mutableMain {
	t.Helper()
	id, err := NewIdentity(true)
	if err != nil {
		t.Fatal(err)
	}
	f := &mutableMain{id: id}
	f.cur.Store(s)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/join", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, joinResponse{Location: "loc", Name: "loc"})
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) {
		if f.down.Load() {
			writeJSON(w, http.StatusInternalServerError, errorResponse{"down"})
			return
		}
		s := f.cur.Load()
		if r.URL.Query().Get("have") == s.Hash() {
			time.Sleep(100 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSON(w, http.StatusOK, configResponse{Hash: s.Hash(), Snapshot: s})
	})
	mux.HandleFunc("POST /v1/status", func(w http.ResponseWriter, r *http.Request) {
		if f.down.Load() {
			writeJSON(w, http.StatusInternalServerError, errorResponse{"down"})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = TLSConfig(id)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	f.addr = strings.TrimPrefix(ts.URL, "https://")
	return f
}

// A new configuration that removes a client is applied while it cannot be
// saved (disk briefly full or read-only). It is saved once the disk
// recovers, so a restart without the main server does not serve the
// removed client again.
func TestConfigSavedAfterDiskRecovers(t *testing.T) {
	x, _ := wg.GenerateKeyPair()
	y, _ := wg.GenerateKeyPair()
	snap := func(withY bool) *core.Snapshot {
		s := &core.Snapshot{Location: "loc", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"},
			FirewallBackend: firewall.BackendNone, OfflineLimit: 24 * 3600,
			Peers: []core.SnapshotPeer{{ID: "a0", PublicKey: x.Public, AllowedIPs: []string{"10.8.0.2/32"}}}}
		if withY {
			s.Peers = append(s.Peers, core.SnapshotPeer{ID: "b1", PublicKey: y.Public, AllowedIPs: []string{"10.8.0.3/32"}})
		}
		return s
	}
	f := newMutableMain(t, snap(true))
	tok, _ := EncodeToken(f.addr, secure.RandomBytes(32), f.id.Cert)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgr")
	mk := sharedDev(t, dir, box, dev)
	w := mk(tok)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	both := []string{x.Public, y.Public}
	slices.Sort(both)
	eventually(t, "serves x and y", func() bool { return slices.Equal(peersOf(t, dev), both) })

	// The disk cannot be written while the admin removes y.
	tmp := filepath.Join(dir, StateFile+".tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	f.cur.Store(snap(false))
	eventually(t, "y is removed", func() bool { return slices.Equal(peersOf(t, dev), []string{x.Public}) })
	time.Sleep(500 * time.Millisecond)
	// The disk recovers; ~20 watchdog ticks and several 204s follow.
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	w.mu.Lock()
	unsaved := w.unsaved
	w.mu.Unlock()
	cancel()
	<-done

	st, err := w.load()
	if err != nil {
		t.Fatal(err)
	}
	if unsaved || slices.ContainsFunc(st.Snapshot.Peers, func(p core.SnapshotPeer) bool { return p.PublicKey == y.Public }) {
		t.Fatalf("the configuration without y was not saved once the disk recovered (unsaved %t)", unsaved)
	}

	// Restart (crash, upgrade, reboot) while the main server cannot be reached.
	f.down.Store(true)
	w2 := mk(tok)
	start(t, w2)
	time.Sleep(500 * time.Millisecond)
	if slices.Contains(peersOf(t, dev), y.Public) {
		t.Error("after a restart the worker serves client y again, which the main server removed before the restart")
	}
}

// A worker that ran 59 minutes without its configuration, then restarts
// with its clock set back to the last contact (or a host without a clock
// after a power cut), keeps counting from those 59 minutes.
func TestClockSetBackBeforeRestart(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgk")
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	t0 := time.Now()
	clock1 := &testClock{now: t0}
	mono1 := &monoClock{}
	w1 := mk(tok)
	w1.now, w1.mono = clock1.Now, mono1.Now
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w1.Run(ctx) }()
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
	f.phase.Store(phaseDown)
	time.Sleep(500 * time.Millisecond) // in-flight long polls end
	clock1.Add(59 * time.Minute)
	mono1.Add(59 * time.Minute)
	time.Sleep(300 * time.Millisecond)
	if !slices.Equal(peersOf(t, dev), []string{f.peer}) {
		t.Fatal("dropped within the limit")
	}
	cancel()
	<-done

	// Restart with the clock set back to the last contact.
	clock2 := &testClock{now: t0}
	mono2 := &monoClock{}
	w2 := mk(tok)
	w2.now, w2.mono = clock2.Now, mono2.Now
	start(t, w2)
	time.Sleep(200 * time.Millisecond)
	// 59 more minutes: 1h58m without configuration in all, limit 1h.
	clock2.Add(59 * time.Minute)
	mono2.Add(59 * time.Minute)
	time.Sleep(500 * time.Millisecond)
	if slices.Equal(peersOf(t, dev), []string{f.peer}) {
		t.Errorf("still serving 1h58m after the last contact (limit 1h): the clock was set back before the restart")
	}
}

// Runs too short for the time without configuration to be saved while
// they run still count: a worker that restarts again and again, with its
// clock set back to the last contact each time, does not serve past its
// offline limit.
func TestShortRunsCountOffline(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgk")
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	t0 := time.Now()
	run := func(offline time.Duration, first bool) {
		t.Helper()
		clock, mono := &testClock{now: t0}, &monoClock{}
		w := mk(tok)
		w.now, w.mono = clock.Now, mono.Now
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- w.Run(ctx) }()
		if first {
			eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
			f.phase.Store(phaseDown)
			time.Sleep(500 * time.Millisecond) // in-flight long polls end
		} else {
			time.Sleep(50 * time.Millisecond)
		}
		mono.Add(offline)
		time.Sleep(50 * time.Millisecond)
		cancel()
		<-done
	}
	run(59*time.Minute, true)
	// 24 runs of 25 s each, too short to be saved while they run: 69
	// minutes without configuration in all, limit 1h.
	for range 24 {
		run(25*time.Second, false)
	}
	w := mk(tok)
	clock := &testClock{now: t0}
	w.now, w.mono = clock.Now, (&monoClock{}).Now
	start(t, w)
	time.Sleep(500 * time.Millisecond)
	if slices.Equal(peersOf(t, dev), []string{f.peer}) {
		t.Errorf("still serving 69 minutes after the last contact (limit 1h), over short runs with the clock set back")
	}
}

// The same short runs, each ended by a kill: what is on disk when a run
// ends is what the next start reads, without Run's last save. The time
// saved at start and while running counts ahead, so they still add up.
func TestKilledRunsCountOffline(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgx")
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	t0 := time.Now()
	run := func(offline time.Duration, first bool) {
		t.Helper()
		clock, mono := &testClock{now: t0}, &monoClock{}
		w := mk(tok)
		w.now, w.mono = clock.Now, mono.Now
		before := savedFor(t, w)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- w.Run(ctx) }()
		if first {
			eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
			f.phase.Store(phaseDown)
			time.Sleep(500 * time.Millisecond) // in-flight long polls end
		} else {
			eventually(t, "saved at start", func() bool { return savedFor(t, w) > before })
		}
		mono.Add(offline)
		if first {
			// The time passes while the worker runs: the watchdog saves it
			// before the kill, as it does every offlineSaveEvery.
			eventually(t, "offline time saved", func() bool { return savedFor(t, w) >= int64(offline/time.Second) })
		}
		onDisk, err := os.ReadFile(w.statePath()) // killed here
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		<-done
		if err := os.WriteFile(w.statePath(), onDisk, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run(59*time.Minute, true)
	for range 24 {
		run(25*time.Second, false)
	}
	w := mk(tok)
	clock := &testClock{now: t0}
	w.now, w.mono = clock.Now, (&monoClock{}).Now
	start(t, w)
	time.Sleep(500 * time.Millisecond)
	if slices.Equal(peersOf(t, dev), []string{f.peer}) {
		t.Errorf("still serving 69 minutes after the last contact (limit 1h), over short runs ended by a kill with the clock set back")
	}
}

// savedFor returns the offline time in the worker state on disk, or -1
// when there is none yet.
func savedFor(t *testing.T, w *Worker) int64 {
	t.Helper()
	st, err := w.load()
	if err != nil {
		t.Fatal(err)
	}
	if st == nil {
		return -1
	}
	return st.OfflineFor
}
