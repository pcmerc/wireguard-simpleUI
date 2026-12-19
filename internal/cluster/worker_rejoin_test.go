package cluster

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// A worker moved to another location with a new token serves none of its
// clients while it joins, also none put on its interface after it started
// trying: the interface is cut before every attempt, not only the first.
func TestRejoinLoopDropsAddedPeers(t *testing.T) {
	for _, withSnap := range []bool{true, false} {
		name := "with a configuration"
		if !withSnap {
			name = "joined, without a configuration yet"
		}
		t.Run(name, func(t *testing.T) {
			f := newFakeMain(t)
			if !withSnap {
				f.phase.Store(phaseNoConfig)
			}
			dir, box := t.TempDir(), newBox(t)
			dev := mockDevice(t, "wgrj")
			mk := sharedDev(t, dir, box, dev)
			w := mk(f.token(t))
			kill := killedOnStop(w)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- w.Run(ctx) }()
			if withSnap {
				eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
			} else {
				eventually(t, "joined", func() bool { w.mu.Lock(); defer w.mu.Unlock(); return w.client != nil })
			}
			kill()
			cancel()
			<-done

			// A token for another location, whose main server cannot be
			// reached: the join is tried again every 5*retry.
			tok, err := EncodeToken(freeAddr(t), secure.RandomBytes(32), f.id.Cert)
			if err != nil {
				t.Fatal(err)
			}
			w2 := mk(tok)
			ctx2, cancel2 := context.WithCancel(context.Background())
			done2 := make(chan error, 1)
			go func() { done2 <- w2.Run(ctx2) }()
			defer func() {
				cancel2()
				if err := <-done2; err != nil {
					t.Errorf("Run: %v", err)
				}
			}()
			eventually(t, "the first cut", func() bool { return len(peersOf(t, dev)) == 0 })
			// Each peer put on the interface goes at a later attempt. The
			// worker may cut it before it can be seen, so it is not looked
			// for after it is added.
			for round := range 3 {
				addPeer(t, dev)
				eventually(t, fmt.Sprintf("peer %d added while joining goes", round+1), func() bool { return len(peersOf(t, dev)) == 0 })
			}
		})
	}
}

// addPeer puts a peer on dev as another program would, without checking
// that it is still there afterwards.
func addPeer(t *testing.T, dev wg.Device) {
	t.Helper()
	srv, _ := wg.GenerateKeyPair()
	kp, _ := wg.GenerateKeyPair()
	if err := dev.Sync(context.Background(), wg.DeviceConfig{PrivateKey: srv.Private, ListenPort: 51820,
		Peers: []wg.ServerPeer{{PublicKey: kp.Public, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.9.0.2/32")}}}}); err != nil {
		t.Fatal(err)
	}
}

// A refusal stands against the answer to a request whose stamp reads the
// same as the refusal on the monotonic clock: a coarse clock cannot tell
// which came first. A request stamped later clears it.
func TestRefusalStandsForEqualReading(t *testing.T) {
	w := newWorker(t, t.TempDir(), newBox(t), "")
	mono := &monoClock{}
	w.mono = mono.Now
	w.st = &workerState{}
	mono.Add(time.Hour)
	w.mu.Lock()
	defer w.mu.Unlock()
	at := w.stampNow()
	w.revokedMono, w.haveRevoked, w.st.Revoked = w.monotonic(), true, true
	w.noteContact(at)
	if !w.st.Revoked {
		t.Fatal("an answer stamped at the refusal's reading undid it")
	}
	mono.Add(time.Millisecond)
	w.noteContact(w.stampNow())
	if w.st.Revoked {
		t.Fatal("an answer to a later request kept the refusal")
	}
}

// The offline time is saved once the main server has not answered for
// offlineSaveAfter, not when slow answers make the time since a request
// was sent pass it: then every poll would save it and the next contact
// reset it.
func TestSlowAnswersDoNotSaveOfflineTime(t *testing.T) {
	dir := t.TempDir()
	w := newWorker(t, dir, newBox(t), "")
	mono, boot := &monoClock{}, &fakeBoot{id: "boot-1"}
	w.mono, w.boot = mono.Now, boot.read
	w.st = &workerState{}
	advance := func(d time.Duration) { mono.Add(d); boot.Add(d) }
	advance(time.Hour)
	w.mu.Lock()
	defer w.mu.Unlock()
	// Each answer comes 65 s after its request (a 50 s long poll and
	// 15 s on the way), and the next request is sent at once.
	at := w.stampNow()
	advance(65 * time.Second)
	w.noteContact(at)
	for i := range 4 {
		at = w.stampNow()
		advance(64 * time.Second)
		w.saveOffline() // the watchdog, just before the answer
		if w.st.OfflineFor != 0 {
			t.Fatalf("poll %d: offline time %d s saved while the main server answers", i, w.st.OfflineFor)
		}
		advance(time.Second)
		w.noteContact(at)
	}
	// No answer for longer: saved.
	advance(offlineSaveAfter * time.Second)
	w.saveOffline()
	if w.st.OfflineFor <= offlineSaveAfter {
		t.Fatalf("offline for %d s, saved %d s", w.offline(), w.st.OfflineFor)
	}
	// A suspend counts as time without an answer too.
	w.noteContact(w.stampNow())
	boot.Add(10 * time.Hour)
	w.saveOffline()
	if w.st.OfflineFor < int64(10*time.Hour/time.Second) {
		t.Fatalf("after a suspend: saved %d s", w.st.OfflineFor)
	}
}
