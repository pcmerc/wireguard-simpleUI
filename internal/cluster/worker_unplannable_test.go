package cluster

import (
	"context"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// storeUnplannable replaces the snapshot that mk's workers have stored with
// one that PlanFromSnapshot refuses, as a state written by a version with
// laxer checks would be after an upgrade. revoked marks the worker as
// refused by the main server.
func storeUnplannable(t *testing.T, mk func(string) *Worker, revoked bool) {
	t.Helper()
	st := savedState(t, mk(""))
	st.Snapshot.MTU = 100
	st.Revoked = revoked
	ws := mk("")
	ws.mu.Lock()
	ws.st = st
	err := ws.save()
	ws.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
}

// A worker joining with a new token cuts its interface before every
// attempt, also when its stored snapshot cannot be planned.
func TestRejoinWithUnplannableSnapshotDropsAddedPeers(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgun1")
	mk := sharedDev(t, dir, box, dev)
	runUntilServing(t, mk(f.token(t)), dev, f.peer)
	storeUnplannable(t, mk, false)

	tok, err := EncodeToken(freeAddr(t), secure.RandomBytes(32), f.id.Cert)
	if err != nil {
		t.Fatal(err)
	}
	w := mk(tok)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	eventually(t, "the first cut", func() bool { return len(peersOf(t, dev)) == 0 })
	stalePeer(t, dev)
	eventually(t, "a peer added since dropped", func() bool { return len(peersOf(t, dev)) == 0 })
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
}

// A cut worker whose stored snapshot cannot be planned removes peers added
// to its interface after the cut, at the watchdog's forced reconcile.
func TestCutWorkerWithUnplannableSnapshotDropsAddedPeers(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgun2")
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	runUntilServing(t, mk(tok), dev, f.peer)
	storeUnplannable(t, mk, true)
	f.phase.Store(phaseRefuse)
	w := mk(tok)
	start(t, w)
	eventually(t, "cut", func() bool { return len(peersOf(t, dev)) == 0 })
	stalePeer(t, dev)
	eventually(t, "a peer added since dropped", func() bool { return len(peersOf(t, dev)) == 0 })
	// Repeated drops of an interface that was already cut are not logged
	// as disconnecting clients again.
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.serving || w.lastKey != keyDropped {
		t.Fatalf("serving %t, key %q", w.serving, w.lastKey)
	}
}

// The slowest answered requests never save the offline time, an answer
// held up to the client timeout loses at most the documented bound, and a
// suspend ended by an answer held across it is saved at the next tick.
func TestOfflineSaveBound(t *testing.T) {
	w := newWorker(t, t.TempDir(), newBox(t), "")
	mono, boot := &monoClock{}, &fakeBoot{id: "boot-1"}
	w.mono, w.boot = mono.Now, boot.read
	w.st = &workerState{}
	advance := func(d time.Duration) { mono.Add(d); boot.Add(d) }
	advance(time.Hour)
	w.mu.Lock()
	defer w.mu.Unlock()
	slowest := clientTimeout - time.Second
	at := w.stampNow()
	advance(slowest)
	w.noteContact(at)
	for i := range 6 {
		at = w.stampNow()
		for range int(slowest / (30 * time.Second)) {
			advance(30 * time.Second)
			w.saveOffline() // the watchdog
		}
		advance(slowest % (30 * time.Second))
		w.saveOffline()
		if w.st.OfflineFor != 0 {
			t.Fatalf("poll %d: offline time %d s saved while the main server answers", i, w.st.OfflineFor)
		}
		w.noteContact(at)
	}

	// The last answer was held until just before the client timeout, then
	// nothing came: the first save, at a watchdog tick, leaves at most the
	// bound unsaved.
	const tick = 30 * time.Second
	bound := offlineSaveAfter*time.Second + clientTimeout + tick
	at = w.stampNow()
	advance(slowest)
	w.noteContact(at)
	for w.st.OfflineFor == 0 {
		if w.offlineTime() > bound {
			t.Fatalf("not saved after %s offline", w.offlineTime())
		}
		advance(tick)
		w.saveOffline()
	}
	if unsaved := w.offlineTime(); unsaved > bound || unsaved > 4*time.Minute {
		t.Fatalf("first save after %s offline", unsaved)
	}

	// A suspend of 10 h ended by an answer to a request sent before it.
	w.noteContact(w.stampNow())
	at = w.stampNow()
	boot.Add(10 * time.Hour)
	advance(time.Second)
	w.noteContact(at)
	advance(tick)
	w.saveOffline()
	if w.st.OfflineFor < int64(10*time.Hour/time.Second) {
		t.Fatalf("suspend not saved at the next tick: %d s", w.st.OfflineFor)
	}
}
