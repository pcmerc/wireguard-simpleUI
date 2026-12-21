package cluster

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// runStoppable runs w and returns a function that stops it cleanly, as
// on SIGTERM, and waits for Run to return.
func runStoppable(t *testing.T, w *Worker) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("the worker did not stop")
		}
	}
	t.Cleanup(stop)
	return stop
}

// A resume whose save failed is saved when the worker stops, once the
// state can be written again, although the time saved ahead already
// covers the time offline.
func TestStopSavesPendingResume(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgps")
	w := sharedDev(t, dir, box, dev)(f.token(t))
	clock, mono, boot := &testClock{now: time.Now()}, &monoClock{}, &fakeBoot{id: "boot-1"}
	boot.Add(time.Hour)
	w.now, w.mono, w.boot = clock.Now, mono.Now, boot.read
	// No regular save comes before the stop.
	w.tick, w.resumeCheck = time.Hour, 20*time.Millisecond
	stop := runStoppable(t, w)
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
	f.phase.Store(phaseDown)
	time.Sleep(500 * time.Millisecond) // in-flight long polls end

	// Writing the state fails while the host is suspended 10 hours.
	tmp := filepath.Join(dir, StateFile+".tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	boot.Add(10 * time.Hour)
	clock.Add(10 * time.Hour)
	w.mu.Unlock()
	suspended := int64(10 * time.Hour / time.Second)
	eventually(t, "the resume is not saved", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.unsaved && w.st.OfflineFor >= suspended
	})
	eventually(t, "the clients are dropped", func() bool { return len(peersOf(t, dev)) == 0 })

	// Writing works again, and the worker stops before any other save.
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	stop()
	if off := savedState(t, w).OfflineFor; off < suspended {
		t.Fatalf("after the stop %d s are saved, not the %d s suspended", off, suspended)
	}
}

// A refusal whose save failed is saved when the worker stops, once the
// state can be written again, although the time saved ahead already
// covers the time offline.
func TestStopSavesPendingRefusal(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgpr")
	w := sharedDev(t, dir, box, dev)(f.token(t))
	clock, mono, boot := &testClock{now: time.Now()}, &monoClock{}, &fakeBoot{id: "boot-1"}
	boot.Add(time.Hour)
	w.now, w.mono, w.boot = clock.Now, mono.Now, boot.read
	w.tick, w.resumeCheck, w.StatsInterval = time.Hour, 20*time.Millisecond, time.Hour
	stop := runStoppable(t, w)
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })

	// A suspend of 3 minutes while the main server cannot be reached is
	// saved with the time ahead.
	f.phase.Store(phaseDown)
	time.Sleep(500 * time.Millisecond)
	w.mu.Lock()
	boot.Add(3 * time.Minute)
	clock.Add(3 * time.Minute)
	w.mu.Unlock()
	eventually(t, "the suspend is saved", func() bool { return savedState(t, w).OfflineFor >= 3*60+offlineSaveEvery })

	// The main server refuses the worker while the state cannot be
	// written.
	tmp := filepath.Join(dir, StateFile+".tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	f.phase.Store(phaseRefuse)
	eventually(t, "refused but not saved", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.st.Revoked && w.unsaved
	})
	eventually(t, "the clients are dropped", func() bool { return len(peersOf(t, dev)) == 0 })
	f.phase.Store(phaseDown)
	time.Sleep(500 * time.Millisecond)
	w.mu.Lock()
	ahead := w.offline() < w.st.OfflineFor
	w.mu.Unlock()
	if !ahead {
		t.Fatal("the time saved ahead does not cover the time offline; the test checks nothing")
	}

	// Writing works again, and the worker stops before any other save.
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	stop()
	if !savedState(t, w).Revoked {
		t.Fatal("the refusal was not saved at the stop")
	}
}

// Clients expire by the time the worker has counted since its last
// contact, on the monotonic and boot clocks, when its wall clock says
// less: a wall clock set back or stopped while the main server cannot be
// reached does not keep an expired client connected.
func TestExpiryCountsOnWorkerClocks(t *testing.T) {
	f := newFakeMain(t)
	t0 := time.Now()
	f.expires.Store(t0.Add(40 * time.Minute).Unix())
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgpe")
	w := sharedDev(t, dir, box, dev)(f.token(t))
	clock, mono, boot := &testClock{now: t0}, &monoClock{}, &fakeBoot{id: "boot-1"}
	boot.Add(time.Hour)
	w.now, w.mono, w.boot = clock.Now, mono.Now, boot.read
	start(t, w)
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
	f.phase.Store(phaseDown)
	time.Sleep(500 * time.Millisecond)

	// 30 minutes pass on the worker's clocks; its wall clock stays at t0.
	// The client has 10 minutes left and stays.
	w.mu.Lock()
	mono.Add(30 * time.Minute)
	boot.Add(30 * time.Minute)
	w.mu.Unlock()
	time.Sleep(500 * time.Millisecond)
	if !slices.Equal(peersOf(t, dev), []string{f.peer}) {
		t.Fatal("a client was dropped before its access expired")
	}

	// 20 more minutes: its access has expired, and it goes, within the
	// offline limit of an hour.
	w.mu.Lock()
	mono.Add(20 * time.Minute)
	boot.Add(20 * time.Minute)
	w.mu.Unlock()
	eventually(t, "the expired client is dropped", func() bool { return len(peersOf(t, dev)) == 0 })
	w.mu.Lock()
	_, serving := w.desired()
	w.mu.Unlock()
	if !serving {
		t.Fatal("the worker is past its offline limit; the test checks nothing")
	}
}
