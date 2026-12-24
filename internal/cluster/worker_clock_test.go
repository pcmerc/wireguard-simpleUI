package cluster

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// epoch is a wall clock a minute after 1970-01-01, as on a host without a
// real-time clock before it synchronises its time.
var epoch = time.Unix(60, 0)

// A last contact that is not known counts as past the offline limit,
// whatever the clock says: with the clock near 1970, the time since 0 is
// short, but the worker still serves none of its clients until the main
// server answers, however long it waits.
func TestUnknownContactNearEpochServesNone(t *testing.T) {
	for _, tc := range []struct {
		name string
		// first is the wall clock of the run that got the configuration.
		first time.Time
		// sameBoot restarts with the boot clock of that run; otherwise it
		// starts again at 0, behind the last save.
		sameBoot bool
	}{
		// The real last contact looks like the future to a clock at 1970.
		{"contact in the future", time.Now(), true},
		// Both runs near 1970, the boot clock behind the last save.
		{"boot clock behind", epoch, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeMain(t)
			dir, box := t.TempDir(), newBox(t)
			dev := mockDevice(t, "wgu")
			mk := sharedDev(t, dir, box, dev)
			tok := f.token(t)
			boot := &fakeBoot{id: "boot-1"}
			boot.Add(time.Hour)
			w := mk(tok)
			w.now, w.boot = (&testClock{now: tc.first}).Now, boot.read
			runUntilServing(t, w, dev, f.peer)
			f.phase.Store(phaseDown)

			clock, mono := &testClock{now: epoch.Add(time.Minute)}, &monoClock{}
			w2 := mk(tok)
			w2.now, w2.mono, w2.boot = clock.Now, mono.Now, (&fakeBoot{id: "boot-1"}).read
			if tc.sameBoot {
				w2.boot = boot.read
			}
			start(t, w2)
			eventually(t, "serves none", func() bool { return len(peersOf(t, dev)) == 0 })
			clock.Add(30 * time.Second)
			mono.Add(30 * time.Second)
			time.Sleep(200 * time.Millisecond)
			if got := peersOf(t, dev); len(got) != 0 {
				t.Fatalf("serves with an unknown last contact and the clock near 1970: %v", got)
			}
			w2.mu.Lock()
			snap, serving := w2.desired()
			w2.mu.Unlock()
			if snap == nil || serving {
				t.Fatalf("desired: snapshot %t, serving %t; want the snapshot without its clients", snap != nil, serving)
			}
			f.phase.Store(phaseValid)
			eventually(t, "serves again once the main server answers", func() bool {
				return slices.Equal(peersOf(t, dev), []string{f.peer})
			})
		})
	}
}

// The time the host is suspended while the worker runs counts toward the
// offline limit by the boot clock, although the monotonic clock stops,
// also with the wall clock held back; and the next save keeps it, so a
// restart in the same boot counts it too.
func TestSuspendWhileRunningCounts(t *testing.T) {
	f := newFakeMain(t) // offline limit 1h
	dir, box := t.TempDir(), newBox(t)
	dev := &keepDev{Device: mockDevice(t, "wgs")}
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	boot := &fakeBoot{id: "boot-1"}
	boot.Add(time.Hour)
	clock, mono := &testClock{now: time.Now()}, &monoClock{}
	w := mk(tok)
	w.now, w.mono, w.boot = clock.Now, mono.Now, boot.read
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
	f.phase.Store(phaseDown)
	time.Sleep(500 * time.Millisecond) // in-flight long polls end

	// Suspended for 10 hours: the boot clock runs on, the monotonic and
	// the wall clock (held back) do not.
	boot.Add(10 * time.Hour)
	eventually(t, "dropped after 10 hours suspended (limit 1h)", func() bool { return len(peersOf(t, dev)) == 0 })
	st := savedState(t, w)
	if st.OfflineAt < int64(10*time.Hour) {
		t.Errorf("the save after the resume records %v without configuration, want at least 10h", time.Duration(st.OfflineAt))
	}
	dev.keep.Store(true) // killed
	cancel()
	<-done

	w2 := mk(tok)
	w2.now, w2.mono, w2.boot = clock.Now, (&monoClock{}).Now, boot.read
	dev.keep.Store(false)
	start(t, w2)
	if got := startedOffline(t, w2); got < 10*time.Hour {
		t.Errorf("a restart in the same boot counts %v without configuration, want at least 10h", got)
	}
}

// stalePeer puts a peer on dev as an earlier server or worker would have
// left it, and returns its key.
func stalePeer(t *testing.T, dev wg.Device) string {
	t.Helper()
	srv, _ := wg.GenerateKeyPair()
	kp, _ := wg.GenerateKeyPair()
	err := dev.Sync(context.Background(), wg.DeviceConfig{PrivateKey: srv.Private, ListenPort: 51820,
		Peers: []wg.ServerPeer{{PublicKey: kp.Public, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.9.0.2/32")}}}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(peersOf(t, dev), []string{kp.Public}) {
		t.Fatal("the stale peer is not on the interface")
	}
	return kp.Public
}

// A worker without a configuration serves no clients, also none an
// earlier server or worker left on its interface: while it cannot join,
// once it joined without a configuration yet, and when it stops.
func TestUnconfiguredWorkerDropsStalePeers(t *testing.T) {
	t.Run("cannot join", func(t *testing.T) {
		f := newFakeMain(t)
		dev := mockDevice(t, "wgn")
		w := sharedDev(t, t.TempDir(), newBox(t), dev)(f.token(t))
		w.Main = "127.0.0.1:1" // nothing listens: the join fails and is retried
		stalePeer(t, dev)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- w.Run(ctx) }()
		eventually(t, "the stale peer is removed while joining", func() bool { return len(peersOf(t, dev)) == 0 })
		stalePeer(t, dev)
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("Run: %v", err)
		}
		if got := peersOf(t, dev); len(got) != 0 {
			t.Errorf("a worker that stops while joining leaves peers on its interface: %v", got)
		}
	})
	t.Run("joined without a configuration", func(t *testing.T) {
		f := newFakeMain(t)
		f.phase.Store(phaseNoConfig) // joins, then no configuration
		dev := mockDevice(t, "wgm")
		mk, tok := sharedDev(t, t.TempDir(), newBox(t), dev), f.token(t)
		w := mk(tok)
		stalePeer(t, dev)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- w.Run(ctx) }()
		eventually(t, "joined", func() bool {
			w.mu.Lock()
			defer w.mu.Unlock()
			return w.client != nil
		})
		eventually(t, "the stale peer is removed", func() bool { return len(peersOf(t, dev)) == 0 })
		stalePeer(t, dev)
		eventually(t, "the watchdog removes a peer added later", func() bool { return len(peersOf(t, dev)) == 0 })
		stalePeer(t, dev)
		cancel()
		if err := <-done; err != nil {
			t.Fatalf("Run: %v", err)
		}
		if got := peersOf(t, dev); len(got) != 0 {
			t.Errorf("a worker without a configuration leaves peers on its interface when it stops: %v", got)
		}
		f.phase.Store(phaseValid)
		start(t, mk(tok))
		eventually(t, "serves its configuration once it arrives", func() bool {
			return slices.Equal(peersOf(t, dev), []string{f.peer})
		})
	})
}

// failClear is a device whose ClearPeers fails while fail is set.
type failClear struct {
	wg.Device
	mu   sync.Mutex
	fail bool
	err  error // os.ErrPermission if nil
}

func (d *failClear) ClearPeers(ctx context.Context) error {
	d.mu.Lock()
	fail, err := d.fail, d.err
	d.mu.Unlock()
	if fail && err != nil {
		return err
	} else if fail {
		return os.ErrPermission
	}
	return d.Device.ClearPeers(ctx)
}

// A worker without a configuration that cannot remove the peers on its
// interface reports it as unhealthy and tries again.
func TestUnconfiguredDropFailureRetried(t *testing.T) {
	f := newFakeMain(t)
	f.phase.Store(phaseNoConfig)
	dev := &failClear{Device: mockDevice(t, "wgr"), fail: true}
	w := sharedDev(t, t.TempDir(), newBox(t), dev)(f.token(t))
	stalePeer(t, dev)
	start(t, w)
	eventually(t, "unhealthy", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.client != nil && w.applyErr != nil
	})
	if len(peersOf(t, dev)) != 1 {
		t.Fatal("the failing device lost its peer")
	}
	dev.mu.Lock()
	dev.fail = false
	dev.mu.Unlock()
	eventually(t, "removed once the device works", func() bool { return len(peersOf(t, dev)) == 0 })
	eventually(t, "healthy again", func() bool { return w.Health() == nil })
}

// The main server learns of an error also when its text is very long.
func TestLongErrorReported(t *testing.T) {
	f := newFakeMain(t)
	f.phase.Store(phaseNoConfig)
	dev := &failClear{Device: mockDevice(t, "wgr"), fail: true, err: errors.New("it failed: " + strings.Repeat("ü\n", maxStatusValue))}
	w := sharedDev(t, t.TempDir(), newBox(t), dev)(f.token(t))
	stalePeer(t, dev)
	start(t, w)
	eventually(t, "reported", func() bool {
		r := f.reported.Load()
		return r != nil && strings.Contains(r.Error, "it failed: ü") && len(r.Error) <= maxReportError && !strings.ContainsRune(r.Error, utf8.RuneError)
	})
}

// A host without a boot clock is named in the log at start: the time a
// worker is stopped or killed then counts only by the time it saved and
// the system clock.
func TestNoBootClockWarns(t *testing.T) {
	f := newFakeMain(t)
	var buf bytes.Buffer
	var mu sync.Mutex
	w := newWorker(t, t.TempDir(), newBox(t), f.token(t))
	w.Log = slog.New(slog.NewTextHandler(&lockedWriter{w: &buf, mu: &mu}, nil))
	start(t, w)
	eventually(t, "warned", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return strings.Contains(buf.String(), "boot clock cannot be read")
	})

	var buf2 bytes.Buffer
	w2 := newWorker(t, t.TempDir(), newBox(t), f.token(t))
	w2.boot = (&fakeBoot{id: "boot-1"}).read
	w2.Log = slog.New(slog.NewTextHandler(&lockedWriter{w: &buf2, mu: &mu}, nil))
	start(t, w2)
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, w2.Device), []string{f.peer}) })
	mu.Lock()
	defer mu.Unlock()
	if strings.Contains(buf2.String(), "boot clock cannot be read") {
		t.Error("warned with a boot clock")
	}
}

type lockedWriter struct {
	w  *bytes.Buffer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
