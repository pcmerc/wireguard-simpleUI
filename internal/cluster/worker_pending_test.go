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

// Clients also expire by the main server's clock, as of its last answer: a
// worker's clock that was behind before the main server was cut off, so
// that the last contact is dated by it, does not keep an expired client
// connected either, also after a restart. With a right clock, nobody
// expires early.
func TestExpiryCountsFromMainServersClock(t *testing.T) {
	for _, c := range []struct {
		name    string
		behind  time.Duration
		after   time.Duration // without the main server
		restart bool
		served  bool
	}{
		{"right clock, not expired", 0, 18 * time.Minute, false, true},
		{"right clock, expired", 0, 22 * time.Minute, false, false},
		{"clock behind, not expired", 5 * time.Hour, 18 * time.Minute, false, true},
		{"clock behind, expired", 5 * time.Hour, 22 * time.Minute, false, false},
		{"clock behind, not expired, restarted", 5 * time.Hour, 18 * time.Minute, true, true},
		{"clock behind, expired, restarted", 5 * time.Hour, 22 * time.Minute, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newFakeMain(t)
			t0 := time.Now()
			f.expires.Store(t0.Add(40 * time.Minute).Unix())
			dir, box, dev := t.TempDir(), newBox(t), mockDevice(t, "wgpm")
			mk := sharedDev(t, dir, box, dev)
			tok := f.token(t)
			clock, mono, boot := &testClock{now: t0.Add(-c.behind)}, &monoClock{}, &fakeBoot{id: "boot-1"}
			boot.Add(time.Hour)
			w := mk(tok)
			w.now, w.mono, w.boot = clock.Now, mono.Now, boot.read
			stop := runStoppable(t, w)
			eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
			pass := func(d time.Duration) {
				w.mu.Lock()
				defer w.mu.Unlock()
				f.ahead.Add(int64(d))
				clock.Add(d)
				mono.Add(d)
				boot.Add(d)
			}
			// 20 minutes with the main server, which has nothing new,
			// then some without it.
			pass(20 * time.Minute)
			n := f.configs.Load()
			eventually(t, "more answers", func() bool { return f.configs.Load() > n+2 })
			f.phase.Store(phaseDown)
			time.Sleep(300 * time.Millisecond)
			pass(c.after)
			if c.restart {
				time.Sleep(300 * time.Millisecond)
				stop()
				w = mk(tok)
				w.now, w.mono, w.boot = clock.Now, (&monoClock{}).Now, boot.read
				start(t, w)
			}
			if c.served {
				if c.restart {
					eventually(t, "serves again", func() bool { return len(peersOf(t, dev)) == 1 })
				}
				time.Sleep(500 * time.Millisecond)
				if len(peersOf(t, dev)) != 1 {
					t.Fatal("a client was dropped before its access expired")
				}
				return
			}
			if c.restart {
				time.Sleep(500 * time.Millisecond) // it serves none from the start
			}
			eventually(t, "the expired client is dropped", func() bool { return len(peersOf(t, dev)) == 0 })
			w.mu.Lock()
			_, serving := w.desired()
			w.mu.Unlock()
			if !serving {
				t.Fatal("the worker is past its offline limit; the test checks nothing")
			}
		})
	}
}

// The main server's clock at the last contact is taken from the date of its
// answer less the time since the request, so an answer held on the way, or
// across a suspend, never puts it ahead.
func TestMainTimeIsNoLaterThanTheContact(t *testing.T) {
	mono, boot := &monoClock{}, &fakeBoot{id: "boot-1"}
	w := &Worker{mono: mono.Now, boot: boot.read, st: &workerState{}}
	date := time.Unix(1_800_000_000, 0)
	at := w.stampNow()
	w.noteDate(date, at)
	if got := date.Unix() - w.st.MainTime; got < 0 || got > 1 {
		t.Fatalf("at once: %d s before the date", got)
	}
	mono.Add(50 * time.Second)
	boot.Add(50 * time.Second)
	w.noteDate(date, at)
	if got := date.Unix() - w.st.MainTime; got < 50 || got > 51 {
		t.Fatalf("after a long poll: %d s before the date", got)
	}
	boot.Add(time.Hour) // suspended
	w.noteDate(date, at)
	if got := date.Unix() - w.st.MainTime; got < 3650 || got > 3651 {
		t.Fatalf("after a suspend: %d s before the date", got)
	}
	w.noteDate(time.Time{}, at)
	if w.st.MainTime != 0 {
		t.Fatal("an answer without a date left the time of the one before")
	}
}

// The main server's clock is taken from the first answer on, before the
// main server is asked again.
func TestMainTimeOfFirstAnswer(t *testing.T) {
	f := newFakeMain(t)
	f.ahead.Store(int64(3 * time.Hour))
	w := sharedDev(t, t.TempDir(), newBox(t), mockDevice(t, "wgpf"))(f.token(t))
	first, second := newHeldConfig(), newHeldConfig()
	f.hold.Store(first)
	start(t, w)
	<-first.taken
	f.hold.Store(second)
	close(first.release)
	<-second.taken
	defer close(second.release)
	w.mu.Lock()
	defer w.mu.Unlock()
	if d := w.st.MainTime - w.st.LastContact; w.st.Snapshot == nil || d < 3*3600-5 || d > 3*3600+1 {
		t.Fatalf("the main server's clock is %d s ahead at the first contact, want 3 hours", d)
	}
}
