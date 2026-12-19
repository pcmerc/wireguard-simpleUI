package cluster

import (
	"context"
	"net/http"
	"net/http/httptest"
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

// holdMain is a scripted main server whose "no change" answers can be held
// on the way. Once hold is set, the next such answer waits until release
// is closed; once down is set, every request gets 500; once refuse is set,
// status reports get 401.
type holdMain struct {
	hold    atomic.Bool
	held    atomic.Int32
	down    atomic.Bool
	refuse  atomic.Bool
	release chan struct{}
	peer    string
	addr    string
	id      *Identity
}

func (f *holdMain) snapshot() *core.Snapshot {
	return &core.Snapshot{Location: "loc", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"},
		FirewallBackend: firewall.BackendNone, OfflineLimit: 3600,
		Peers: []core.SnapshotPeer{{ID: "aa", PublicKey: f.peer, AllowedIPs: []string{"10.8.0.2/32"}}}}
}

func newHoldMain(t *testing.T) *holdMain {
	t.Helper()
	id, err := NewIdentity(true)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := wg.GenerateKeyPair()
	f := &holdMain{peer: kp.Public, id: id, release: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/join", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, joinResponse{Location: "loc", Name: "loc"})
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) {
		if f.down.Load() {
			writeJSON(w, http.StatusInternalServerError, errorResponse{"down"})
			return
		}
		s := f.snapshot()
		if r.URL.Query().Get("have") != s.Hash() {
			writeJSON(w, http.StatusOK, configResponse{Hash: s.Hash(), Snapshot: s})
			return
		}
		if f.hold.Load() {
			f.held.Add(1)
			select {
			case <-f.release:
			case <-r.Context().Done():
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /v1/status", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case f.refuse.Load():
			writeJSON(w, http.StatusUnauthorized, errorResponse{"removed"})
		case f.down.Load() || f.hold.Load():
			writeJSON(w, http.StatusInternalServerError, errorResponse{"down"})
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = TLSConfig(id)
	ts.StartTLS()
	t.Cleanup(func() {
		select {
		case <-f.release:
		default:
			close(f.release)
		}
		ts.Close()
	})
	f.addr = strings.TrimPrefix(ts.URL, "https://")
	return f
}

func (f *holdMain) token(t *testing.T) string {
	t.Helper()
	tok, err := EncodeToken(f.addr, secure.RandomBytes(32), f.id.Cert)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// An answer held on the way while the host was suspended counts as a
// contact from when its request was sent: the suspended time still counts
// toward the offline limit, on the boot and the wall clock, while the
// monotonic clock (and with it the HTTP client's timeouts) stood still.
func TestHeldAnswerCountsFromSend(t *testing.T) {
	f := newHoldMain(t)
	dev := mockDevice(t, "wgh")
	w := sharedDev(t, t.TempDir(), newBox(t), dev)(f.token(t))
	boot := &fakeBoot{id: "boot-1"}
	boot.Add(time.Hour)
	t0 := time.Now()
	clock, mono := &testClock{now: t0}, &monoClock{}
	w.now, w.mono, w.boot = clock.Now, mono.Now, boot.read
	start(t, w)
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })

	f.hold.Store(true)
	eventually(t, "a long poll is held", func() bool { return f.held.Load() >= 1 })
	boot.Add(10 * time.Hour) // suspended
	clock.Add(10 * time.Hour)
	eventually(t, "cut after the resume", func() bool { return len(peersOf(t, dev)) == 0 })

	f.down.Store(true)
	close(f.release) // the held answer arrives
	time.Sleep(500 * time.Millisecond)
	w.mu.Lock()
	off, last := w.offlineTime(), w.st.LastContact
	w.mu.Unlock()
	if off < 10*time.Hour {
		t.Errorf("after the held answer the worker counts %v without its configuration, want at least the 10h suspended", off)
	}
	if last > t0.Unix() {
		t.Errorf("the held answer set the last contact %v after its request was sent", time.Unix(last, 0).Sub(t0))
	}
	if got := peersOf(t, dev); len(got) != 0 {
		t.Errorf("serves again after an answer whose request was sent 10h ago (limit 1h): %v", got)
	}
}

// A refusal the worker took after a request was sent stands when the
// answer to that request arrives: here the status report is refused while
// a long poll is held, then the held "no change" answer comes.
func TestHeldAnswerKeepsLaterRefusal(t *testing.T) {
	f := newHoldMain(t)
	dev := mockDevice(t, "wgr")
	w := sharedDev(t, t.TempDir(), newBox(t), dev)(f.token(t))
	clock, mono := &testClock{now: time.Now()}, &monoClock{}
	w.now, w.mono = clock.Now, mono.Now
	start(t, w)
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })

	f.hold.Store(true)
	eventually(t, "a long poll is held", func() bool { return f.held.Load() >= 1 })
	mono.Add(time.Second)
	f.refuse.Store(true)
	eventually(t, "cut by the refusal", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.st.Revoked && len(peersOf(t, dev)) == 0
	})

	// From now on the main server cannot be reached: only the held
	// answer comes.
	f.down.Store(true)
	f.refuse.Store(false)
	close(f.release)
	time.Sleep(500 * time.Millisecond)
	w.mu.Lock()
	revoked := w.st.Revoked
	w.mu.Unlock()
	if !revoked || len(peersOf(t, dev)) != 0 {
		t.Errorf("the answer to a request sent before the refusal undid it: revoked %t, peers %v", revoked, peersOf(t, dev))
	}
	if st := savedState(t, w); !st.Revoked {
		t.Error("the refusal is not saved")
	}
}

// A worker that cannot join drops the peers put on its interface while it
// retries, not only those there at its first attempt.
func TestJoinLoopDropsAddedPeers(t *testing.T) {
	f := newFakeMain(t)
	dev := mockDevice(t, "wgj")
	w := sharedDev(t, t.TempDir(), newBox(t), dev)(f.token(t))
	w.Main = "127.0.0.1:1" // the main server cannot be reached: join retried
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	}()
	eventually(t, "the first drop", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.lastKey == keyDropped
	})
	stalePeer(t, dev)
	eventually(t, "a peer added while joining goes", func() bool { return len(peersOf(t, dev)) == 0 })
}

// A new configuration saves the contact with it: a restart in the same
// boot right after does not count the suspend before the contact.
func TestNewConfigSavesContact(t *testing.T) {
	x, _ := wg.GenerateKeyPair()
	y, _ := wg.GenerateKeyPair()
	snap := func(withY bool) *core.Snapshot {
		s := &core.Snapshot{Location: "loc", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"},
			FirewallBackend: firewall.BackendNone, OfflineLimit: 3600,
			Peers: []core.SnapshotPeer{{ID: "a0", PublicKey: x.Public, AllowedIPs: []string{"10.8.0.2/32"}}}}
		if withY {
			s.Peers = append(s.Peers, core.SnapshotPeer{ID: "b1", PublicKey: y.Public, AllowedIPs: []string{"10.8.0.3/32"}})
		}
		return s
	}
	f := newMutableMain(t, snap(true))
	tok, err := EncodeToken(f.addr, secure.RandomBytes(32), f.id.Cert)
	if err != nil {
		t.Fatal(err)
	}
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgn")
	mk := sharedDev(t, dir, box, dev)
	boot := &fakeBoot{id: "boot-1"}
	boot.Add(time.Hour)
	clock, mono := &testClock{now: time.Now()}, &monoClock{}
	w := mk(tok)
	w.now, w.mono, w.boot = clock.Now, mono.Now, boot.read
	w.tick = time.Hour // only the contact saves between the resume and the kill
	kill := killedOnStop(w)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	both := []string{x.Public, y.Public}
	slices.Sort(both)
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, dev), both) })
	f.down.Store(true)
	time.Sleep(400 * time.Millisecond)
	boot.Add(10 * time.Hour) // suspended; meanwhile y was removed
	clock.Add(10 * time.Hour)
	f.cur.Store(snap(false))
	f.down.Store(false)
	eventually(t, "the new configuration is taken", func() bool { return slices.Equal(peersOf(t, dev), []string{x.Public}) })
	time.Sleep(300 * time.Millisecond)
	kill()
	cancel()
	<-done

	f.down.Store(true) // the restart does not reach the main server
	w2 := mk(tok)
	w2.now, w2.mono, w2.boot = clock.Now, (&monoClock{}).Now, boot.read
	start(t, w2)
	if got := startedOffline(t, w2); got > time.Hour {
		t.Errorf("a restart right after a new configuration counts %v without configuration", got)
	}
	time.Sleep(200 * time.Millisecond)
	if got := peersOf(t, dev); !slices.Equal(got, []string{x.Public}) {
		t.Errorf("a restart right after a new configuration serves %v, want the new configuration", got)
	}
}
