package cluster

import (
	"context"
	"encoding/json"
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

// fakeBoot is a boot clock that tests move forward. The runs of one boot
// share it, while their wall and monotonic clocks start again.
type fakeBoot struct {
	id string
	d  atomic.Int64
}

func (b *fakeBoot) read() (string, time.Duration, bool) { return b.id, time.Duration(b.d.Load()), true }
func (b *fakeBoot) Add(d time.Duration)                 { b.d.Add(int64(d)) }

// downDev counts how often the interface is taken down.
type downDev struct {
	wg.Device
	downs atomic.Int32
}

func (d *downDev) Down(ctx context.Context) error {
	d.downs.Add(1)
	return d.Device.Down(ctx)
}

// peakDev records the most peers a Sync applied.
type peakDev struct {
	wg.Device
	most atomic.Int32
}

func (d *peakDev) Sync(ctx context.Context, cfg wg.DeviceConfig) error {
	if n := int32(len(cfg.Peers)); n > d.most.Load() {
		d.most.Store(n)
	}
	return d.Device.Sync(ctx, cfg)
}

// savedState reads the state the next start would read.
func savedState(t *testing.T, w *Worker) *workerState {
	t.Helper()
	st, err := w.load()
	if err != nil || st == nil {
		t.Fatalf("load: %v", err)
	}
	return st
}

// startedOffline waits for w to start and returns how long it counts it
// has been without its configuration.
func startedOffline(t *testing.T, w *Worker) time.Duration {
	t.Helper()
	var got time.Duration
	eventually(t, "the worker started", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.st == nil || !w.haveContact || w.client == nil {
			return false
		}
		got = w.offlineTime()
		return true
	})
	return got
}

// A worker that stops disconnects its clients: no process is left to
// enforce the offline limit or a removal on the main server. The interface
// stays.
func TestWorkerStopDisconnects(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := &downDev{Device: mockDevice(t, "wgq")}
	w := sharedDev(t, dir, box, dev)(f.token(t))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := peersOf(t, dev); len(got) != 0 {
		t.Errorf("a stopped worker leaves its clients connected: %v", got)
	}
	if n := dev.downs.Load(); n != 0 {
		t.Errorf("the interface was taken down %d times", n)
	}
}

// Within a boot, the time a worker was killed counts toward its offline
// limit by the boot clock, whatever the wall clock says: here it runs 59
// minutes without configuration, is killed with its peer left on the
// interface, and starts again 10 hours later with the clock set back.
func TestKilledTimeCountsInSameBoot(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgb")
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	boot := &fakeBoot{id: "boot-1"}
	boot.Add(time.Hour)
	t0 := time.Now()
	clock, mono := &testClock{now: t0}, &monoClock{}
	w := mk(tok)
	w.now, w.mono, w.boot = clock.Now, mono.Now, boot.read
	kill := killedOnStop(w)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
	f.phase.Store(phaseDown)
	time.Sleep(500 * time.Millisecond) // in-flight long polls end
	clock.Add(59 * time.Minute)
	mono.Add(59 * time.Minute)
	boot.Add(59 * time.Minute)
	time.Sleep(300 * time.Millisecond)
	if !slices.Equal(peersOf(t, dev), []string{f.peer}) {
		t.Fatal("dropped within the limit")
	}
	onDisk, err := os.ReadFile(w.statePath())
	if err != nil {
		t.Fatal(err)
	}
	kill()
	cancel()
	<-done
	if err := os.WriteFile(w.statePath(), onDisk, 0o600); err != nil {
		t.Fatal(err)
	}

	boot.Add(10 * time.Hour)
	w2 := mk(tok)
	w2.now, w2.mono, w2.boot = (&testClock{now: t0.Add(59 * time.Minute)}).Now, (&monoClock{}).Now, boot.read
	start(t, w2)
	if got := startedOffline(t, w2); got < 10*time.Hour+59*time.Minute {
		t.Errorf("counts %v without configuration, want at least 10h59m", got)
	}
	eventually(t, "the restarted worker drops its clients, 10h59m after the last contact (limit 1h)", func() bool {
		return len(peersOf(t, dev)) == 0
	})
}

// Within a boot, short runs ended by a kill count exactly the time they
// ran and the time between them: none is lost, and restarts do not bring
// the limit forward.
func TestKilledRunsCountExactlyInSameBoot(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wge")
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	boot := &fakeBoot{id: "boot-1"}
	t0 := time.Now()
	var truth time.Duration
	run := func(first bool) {
		t.Helper()
		clock, mono := &testClock{now: t0}, &monoClock{}
		w := mk(tok)
		w.now, w.mono, w.boot = clock.Now, mono.Now, boot.read
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- w.Run(ctx) }()
		step := 25 * time.Second
		if first {
			eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
			f.phase.Store(phaseDown)
			time.Sleep(500 * time.Millisecond) // in-flight long polls end
			step = 55 * time.Minute
		} else if got := startedOffline(t, w); got < truth || got > truth+time.Second {
			t.Fatalf("a start counts %v without configuration, want %v", got, truth)
		}
		mono.Add(step)
		boot.Add(step)
		truth += step
		time.Sleep(100 * time.Millisecond)
		onDisk, err := os.ReadFile(w.statePath()) // killed here
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		<-done
		if err := os.WriteFile(w.statePath(), onDisk, 0o600); err != nil {
			t.Fatal(err)
		}
		boot.Add(2 * time.Second) // the restart
		truth += 2 * time.Second
	}
	run(true)
	for range 8 { // 55 minutes + 8 × 27 s: 58m36s
		run(false)
	}
	w := mk(tok)
	w.now, w.mono, w.boot = (&testClock{now: t0}).Now, (&monoClock{}).Now, boot.read
	start(t, w)
	if got := startedOffline(t, w); got < truth || got > truth+time.Second {
		t.Fatalf("a start counts %v without configuration, want %v", got, truth)
	}
	time.Sleep(200 * time.Millisecond)
	if !slices.Equal(peersOf(t, dev), []string{f.peer}) {
		t.Fatalf("dropped after %v without configuration (limit 1h)", truth)
	}
	for range 6 { // 6 × 27 s more: 61m18s
		run(false)
	}
	w = mk(tok)
	w.now, w.mono, w.boot = (&testClock{now: t0}).Now, (&monoClock{}).Now, boot.read
	start(t, w)
	eventually(t, "dropped past the limit", func() bool { return len(peersOf(t, dev)) == 0 })
}

// A boot clock behind the one of the last save says nothing about how long
// ago that was: the worker serves no clients until the main server
// answers.
func TestBootClockBehindServesNone(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgz")
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	boot := &fakeBoot{id: "boot-1"}
	boot.Add(time.Hour)
	w := mk(tok)
	w.boot = boot.read
	runUntilServing(t, w, dev, f.peer)
	f.phase.Store(phaseDown)
	w2 := mk(tok)
	w2.boot = (&fakeBoot{id: "boot-1"}).read // back at 0
	start(t, w2)
	eventually(t, "serves none", func() bool { return len(peersOf(t, dev)) == 0 })
	f.phase.Store(phaseValid)
	eventually(t, "serves again once the main server answers", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
}

// After a reboot (another boot ID) the boot clock says nothing: the time
// saved ahead counts, also when a kill came before the first save of a run.
// Only the first run of an offline period can lose time, up to
// offlineSaveAfter, so kills just before each save do not add up.
func TestKillsBeforeOfflineSavesOtherBoot(t *testing.T) {
	f := newFakeMain(t) // offline limit 1h
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgo")
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	t0 := time.Now()
	var truth time.Duration
	run := func(first bool) {
		t.Helper()
		clock, mono := &testClock{now: t0}, &monoClock{}
		w := mk(tok)
		w.now, w.mono = clock.Now, mono.Now
		var ago int64
		if !first {
			ago = savedState(t, mk(tok)).OfflineFor
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- w.Run(ctx) }()
		if first {
			eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
			f.phase.Store(phaseDown)
			time.Sleep(500 * time.Millisecond) // in-flight long polls end
		} else {
			startedOffline(t, w)
		}
		// A second before the next save without the time saved ahead.
		next := max(int64(offlineSaveAfter), ago+offlineSaveEvery)
		if first {
			next = offlineSaveAfter
		}
		step := time.Duration(next-ago-1) * time.Second
		mono.Add(step)
		truth += step
		time.Sleep(300 * time.Millisecond)        // several watchdog ticks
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
	run(true)
	for range 4 {
		run(false)
	}
	saved := time.Duration(savedState(t, mk(tok)).OfflineFor) * time.Second
	if lost := truth - saved; lost > offlineSaveAfter*time.Second {
		t.Errorf("after 5 kills, %v without configuration and %v saved: %v lost", truth, saved, lost)
	}
}

// A run that reaches the main server gets its configuration at once, not
// at the end of a long poll, so restarts shorter than the long poll do not
// count as time without configuration.
func TestShortRunGetsContact(t *testing.T) {
	m := newMain(t, func(s *Server) { s.LongPoll = 50 * time.Second }) // as shipped
	l := m.location(t, "fra")
	tok := m.token(t, l)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgt")
	mk := sharedDev(t, dir, box, dev)
	w := mk(tok)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	eventually(t, "the worker has its configuration", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.st != nil && w.st.Hash != ""
	})
	cancel()
	<-done

	// Restarted 10 minutes later, while nothing changed.
	later := time.Now().Add(10 * time.Minute)
	w2 := mk(tok)
	w2.now = (&testClock{now: later}).Now
	start(t, w2)
	eventually(t, "the restarted worker gets its configuration at once", func() bool {
		w2.mu.Lock()
		defer w2.mu.Unlock()
		return w2.st != nil && w2.st.LastContact == later.Unix() && w2.st.OfflineFor == 0
	})
}

// A worker that cannot save its state at start applies nothing: it stops
// with its clients disconnected, without serving them for a moment first.
func TestWorkerSaveFailureAtStartServesNone(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgn")
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	runUntilServing(t, mk(tok), dev, f.peer)
	f.phase.Store(phaseDown)
	if err := os.Mkdir(filepath.Join(dir, StateFile+".tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	spy := &peakDev{Device: dev}
	w := mk(tok)
	w.Device, w.Applier.Device = spy, spy
	if err := w.Run(context.Background()); err == nil {
		t.Fatal("Run did not fail")
	}
	if n := spy.most.Load(); n != 0 {
		t.Errorf("%d clients were applied before the state could be saved", n)
	}
	if got := peersOf(t, dev); len(got) != 0 {
		t.Errorf("Run failed and left the interface serving %v", got)
	}
}

// stallingMain is a main server whose configuration answers can stall
// halfway through the body, as when a host on the worker's network lets
// the first TLS record through and drops the rest.
type stallingMain struct {
	stall   atomic.Bool
	stalled atomic.Int32
	peer    string
	addr    string
	id      *Identity
}

func newStallingMain(t *testing.T) *stallingMain {
	t.Helper()
	id, err := NewIdentity(true)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := wg.GenerateKeyPair()
	other, _ := wg.GenerateKeyPair()
	f := &stallingMain{peer: kp.Public, id: id}
	snap := func(changed bool) *core.Snapshot {
		s := &core.Snapshot{Location: "loc", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"},
			FirewallBackend: firewall.BackendNone, OfflineLimit: 3600,
			Peers: []core.SnapshotPeer{{ID: "aa", PublicKey: f.peer, AllowedIPs: []string{"10.8.0.2/32"}}}}
		if changed {
			s.Peers = append(s.Peers, core.SnapshotPeer{ID: "bb", PublicKey: other.Public, AllowedIPs: []string{"10.8.0.3/32"}})
		}
		return s
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/join", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, joinResponse{Location: "loc", Name: "loc"})
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) {
		if !f.stall.Load() {
			s := snap(false)
			if r.URL.Query().Get("have") == s.Hash() {
				time.Sleep(100 * time.Millisecond)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			writeJSON(w, http.StatusOK, configResponse{Hash: s.Hash(), Snapshot: s})
			return
		}
		s := snap(true)
		b, _ := json.Marshal(configResponse{Hash: s.Hash(), Snapshot: s})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b[:len(b)/2])
		w.(http.Flusher).Flush()
		f.stalled.Add(1)
		defer f.stalled.Add(-1)
		<-r.Context().Done()
	})
	mux.HandleFunc("POST /v1/status", func(w http.ResponseWriter, r *http.Request) {
		if f.stall.Load() {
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

// A configuration body that stalls does not hold up the watchdog: the
// time without configuration is still saved, and the offline limit still
// disconnects the clients while the body is being read.
func TestStalledConfigBodyKeepsLimit(t *testing.T) {
	f := newStallingMain(t)
	tok, err := EncodeToken(f.addr, secure.RandomBytes(32), f.id.Cert)
	if err != nil {
		t.Fatal(err)
	}
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgl")
	w := sharedDev(t, dir, box, dev)(tok)
	mono := &monoClock{}
	w.mono = mono.Now
	start(t, w)
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
	f.stall.Store(true)
	eventually(t, "a configuration body stalls", func() bool { return f.stalled.Load() > 0 })
	held := true
	for range 20 {
		if w.mu.TryLock() {
			w.mu.Unlock()
			held = false
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if held {
		t.Fatal("the worker's lock stays held while a configuration body stalls")
	}
	mono.Add(30 * time.Minute)
	eventually(t, "the time without configuration is saved", func() bool {
		return savedState(t, w).OfflineFor >= 30*60
	})
	mono.Add(31 * time.Minute)
	eventually(t, "the clients are dropped past the limit", func() bool { return len(peersOf(t, dev)) == 0 })
	if f.stalled.Load() == 0 {
		t.Fatal("the body stopped stalling before the end of the test")
	}
}

// A resume from suspend is saved and applied within about a second, not at
// the next tick: Go's timers stand while the host sleeps, so that tick
// could come up to a tick after the resume, and an unclean reboot in
// between would lose the time suspended. Time that passes on both clocks
// is no resume.
func TestResumeSavedAtOnce(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgr")
	w := sharedDev(t, dir, box, dev)(f.token(t))
	clock, mono, boot := &testClock{now: time.Now()}, &monoClock{}, &fakeBoot{id: "boot-1"}
	boot.Add(time.Hour)
	w.now, w.mono, w.boot = clock.Now, mono.Now, boot.read
	w.tick, w.resumeCheck = time.Hour, 20*time.Millisecond
	start(t, w)
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
	f.phase.Store(phaseDown)
	time.Sleep(500 * time.Millisecond) // in-flight long polls end

	// Ten minutes of running, on both clocks, in steps a reading between
	// the two cannot take for a resume: nothing runs before the tick.
	for range 1200 {
		mono.Add(500 * time.Millisecond)
		boot.Add(500 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if off := savedState(t, w).OfflineFor; off >= 5*60 {
		t.Fatalf("time on both clocks taken for a resume: %d s saved", off)
	}
	if !slices.Equal(peersOf(t, dev), []string{f.peer}) {
		t.Fatal("dropped within the limit")
	}

	// Suspended 10 hours: only the boot clock ran.
	boot.Add(10 * time.Hour)
	resumed := time.Now()
	eventually(t, "the suspend is saved", func() bool {
		return savedState(t, w).OfflineFor >= int64((10*time.Hour+10*time.Minute)/time.Second)
	})
	eventually(t, "the clients are dropped", func() bool { return len(peersOf(t, dev)) == 0 })
	if d := time.Since(resumed); d > 2*time.Second {
		t.Fatalf("saved %v after the resume", d)
	}
}

// An answer held on the way across a suspend, and delivered after the
// watchdog saved the time suspended, keeps that time saved: the contact it
// brings counts from before the suspend, and an unclean reboot right after
// it still counts the suspend.
func TestHeldAnswerKeepsResumeSave(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgh")
	w := sharedDev(t, dir, box, dev)(f.token(t))
	clock, mono, boot := &testClock{now: time.Now()}, &monoClock{}, &fakeBoot{id: "boot-1"}
	boot.Add(time.Hour)
	w.now, w.mono, w.boot = clock.Now, mono.Now, boot.read
	// No regular save comes in time to hide a lost one.
	w.tick, w.resumeCheck = time.Hour, 20*time.Millisecond
	start(t, w)
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })

	// The next long poll is held on the way, and everything after it fails.
	h := newHeldConfig()
	f.hold.Store(h)
	select {
	case <-h.taken:
	case <-time.After(10 * time.Second):
		t.Fatal("no configuration request")
	}
	f.phase.Store(phaseDown)

	// Suspended 10 hours: the boot clock and the wall clock ran.
	boot.Add(10 * time.Hour)
	clock.Add(10 * time.Hour)
	suspended := int64(10 * time.Hour / time.Second)
	eventually(t, "the suspend is saved", func() bool { return savedState(t, w).OfflineFor >= suspended })
	eventually(t, "the clients are dropped", func() bool { return len(peersOf(t, dev)) == 0 })

	// Then the held answer comes. The worker asks again only once it has
	// taken it, and saved what it changed.
	time.Sleep(300 * time.Millisecond)
	n := f.configs.Load()
	close(h.release)
	eventually(t, "the held answer is taken", func() bool { return f.configs.Load() > n })
	if off := savedState(t, w).OfflineFor; off < suspended {
		t.Fatalf("after the held answer %d s are saved, not the %d s suspended", off, suspended)
	}
	if len(peersOf(t, dev)) != 0 {
		t.Fatal("the held answer brought the clients back")
	}
}

// A resume that comes while the state is unsaved, after a failed write,
// saves the time suspended with the state, not the state as it was: an
// unclean reboot right after the resume still counts the suspend.
func TestResumeSavedAfterFailedSave(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgu")
	w := sharedDev(t, dir, box, dev)(f.token(t))
	clock, mono, boot := &testClock{now: time.Now()}, &monoClock{}, &fakeBoot{id: "boot-1"}
	boot.Add(time.Hour)
	w.now, w.mono, w.boot = clock.Now, mono.Now, boot.read
	// No regular save comes in time to hide a lost one.
	w.tick, w.resumeCheck = time.Hour, 20*time.Millisecond
	start(t, w)
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
	f.phase.Store(phaseDown)
	time.Sleep(500 * time.Millisecond) // in-flight long polls end

	// Writing the state fails (a directory where its temporary file goes)
	// when a first suspend of ten minutes is saved.
	tmp := filepath.Join(dir, StateFile+".tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	boot.Add(10 * time.Minute)
	eventually(t, "the save fails", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.unsaved
	})

	// Writing works again, and the host is suspended 10 hours (all at
	// once, under the lock, so that no check comes between).
	w.mu.Lock()
	err := os.Remove(tmp)
	boot.Add(10 * time.Hour)
	clock.Add(10 * time.Hour)
	w.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	suspended := int64(10 * time.Hour / time.Second)
	eventually(t, "the state is saved", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return !w.unsaved
	})
	if off := savedState(t, w).OfflineFor; off < suspended {
		t.Fatalf("after the resume %d s are saved, not the %d s suspended", off, suspended)
	}
	eventually(t, "the clients are dropped", func() bool { return len(peersOf(t, dev)) == 0 })
}
