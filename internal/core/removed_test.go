package core

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// meter is an interface whose peers move what the test says, until they are
// removed.
type meter struct {
	wg.Device
	mu    sync.Mutex
	moved map[string]int64
}

func (m *meter) add(key string, n int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.moved[key] += n
}

func (m *meter) Peers(ctx context.Context) ([]wg.PeerStat, error) {
	list, err := m.Device.Peers(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range list {
		list[i].Endpoint, list[i].LatestHandshake = "192.0.2.10:1", time.Now()
		list[i].RxBytes, list[i].TxBytes = m.moved[list[i].PublicKey], 0
	}
	return list, err
}

func (m *meter) forget(ctx context.Context) error {
	list, err := m.Device.Peers(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	there := map[string]bool{}
	for _, p := range list {
		there[p.PublicKey] = true
	}
	for k := range m.moved {
		if !there[k] {
			delete(m.moved, k)
		}
	}
	return err
}

func (m *meter) Sync(ctx context.Context, cfg wg.DeviceConfig) error {
	if err := m.Device.Sync(ctx, cfg); err != nil {
		return err
	}
	return m.forget(ctx)
}

func (m *meter) RemovePeers(ctx context.Context, keys []string) error {
	if err := m.Device.RemovePeers(ctx, keys); err != nil {
		return err
	}
	return m.forget(ctx)
}

// What a client moved until its peer was removed counts too, or whoever
// changes its key often enough, or has it locked and unlocked, would move more
// than the limit allows.
func TestDataOfRemovedPeers(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	m := &meter{Device: svc.Device, moved: map[string]int64{}}
	svc.Device = wg.Counted(m)
	svc.Collector = wg.NewCollector(svc.Device, time.Second, time.Hour, svc.Log)
	now := time.Now().UTC().Truncate(24 * time.Hour).Add(12 * time.Hour)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	look := func() {
		t.Helper()
		svc.Collector.Poll(ctx)
		now = now.Add(10 * time.Second)
		must(svc.recordHistory(ctx, now, true))
	}
	// The history begins before the client is made: a new one counts from
	// its first byte.
	look()
	svc.history.began = time.Now()
	time.Sleep(10 * time.Millisecond)
	alice, _, c := handedClient(t, svc)
	limitClient(t, svc, c, dataLimit(1<<30, store.ActionCut, 0))
	counted := func(when string, want int64) {
		t.Helper()
		if got := movedBy(t, svc, store.ClientSubject(c.ID)); got != want {
			t.Errorf("%s: the client moved %d, want %d", when, got, want)
		}
		if got := movedBy(t, svc, store.UserSubject(alice.ID)); got != want {
			t.Errorf("%s: its owner moved %d, want %d", when, got, want)
		}
	}
	current := func() *store.Client {
		t.Helper()
		cur, err := svc.Store.GetClient(ctx, c.ID)
		must(err)
		return cur
	}
	key := func() string { return current().PublicKey }
	newKey := func() {
		t.Helper()
		kp, err := wg.GenerateKeyPair()
		must(err)
		must(svc.RotateKeys(ctx, current(), kp.Public))
	}
	m.add(key(), 100)
	look()
	counted("a new client", 100)
	for range 3 {
		m.add(key(), 50)
		newKey()
	}
	counted("not read yet", 100)
	look()
	counted("three keys", 250)
	m.add(key(), 1)
	look()
	counted("the last one", 251)

	// Off and on again, with the same key.
	m.add(key(), 40)
	for _, on := range []bool{false, true} {
		_, err := svc.SetClientsEnabled(ctx, []*store.Client{current()}, on, nil)
		must(err)
	}
	m.add(key(), 9)
	look()
	counted("off and on", 300)
	look()
	counted("nothing more", 300)

	// The count of its owner is of no less when the client is deleted.
	limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(1<<30, store.ActionCut, 0))
	m.add(key(), 30)
	_, err := svc.DeleteClients(ctx, []*store.Client{current()}, nil)
	must(err)
	look()
	if got := movedBy(t, svc, store.UserSubject(alice.ID)); got != 330 {
		t.Errorf("after the client was deleted its owner moved %d, want 330", got)
	}
}

// A worker reports what the clients it removed had moved, once or again.
func TestDataOfRemovedPeersAtWorker(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	loc := join(t, svc, mkLocation(t, svc, "fra", ""), strings.Repeat("a", 64))
	now := time.Now().UTC().Truncate(24 * time.Hour).Add(12 * time.Hour)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(svc.recordHistory(ctx, now, true))
	alice, _, c := handedClient(t, svc)
	limitClient(t, svc, c, dataLimit(1<<30, store.ActionCut, 0))
	added := now.Add(time.Second)
	stat := func(key string, n int64) wg.PeerStat {
		return wg.PeerStat{PublicKey: key, Endpoint: "192.0.2.10:1", LatestHandshake: now, RxBytes: n, Added: added}
	}
	report := func(run string, n int64, removed ...RemovedPeer) {
		t.Helper()
		cur, err := svc.Store.GetClient(ctx, c.ID)
		must(err)
		snap, err := svc.LocationSnapshot(ctx, loc)
		must(err)
		svc.NoteGiven(loc.ID, snap)
		must(svc.LocationReport(ctx, loc, Report{Version: "1.0.0", Implementation: "wireguard", Run: run, Peers: []wg.PeerStat{stat(cur.PublicKey, n)}, Removed: removed}))
		now = now.Add(10 * time.Second)
		must(svc.recordHistory(ctx, now, true))
	}
	counted := func(when string, want int64) {
		t.Helper()
		if got := movedBy(t, svc, store.UserSubject(alice.ID)); got != want {
			t.Errorf("%s: %d, want %d", when, got, want)
		}
	}
	current := func() *store.Client {
		t.Helper()
		cur, err := svc.Store.GetClient(ctx, c.ID)
		must(err)
		return cur
	}
	first := c.PublicKey
	report("r1", 100)
	counted("a new client", 100)
	kp, err := wg.GenerateKeyPair()
	must(err)
	must(svc.RotateKeys(ctx, c, kp.Public))
	stranger, err := wg.GenerateKeyPair()
	must(err)
	was := []RemovedPeer{{PeerStat: stat(first, 150), N: 1}, {PeerStat: stat(stranger.Public, 1<<20), N: 2}}
	report("r1", 7, was...)
	counted("another key", 157)
	report("r1", 7, was...)
	counted("the same report", 157)
	report("r1", 8, append(was, RemovedPeer{PeerStat: stat(kp.Public, 9), N: 3})...)
	counted("removed and there again", 167)
	// Another start of the worker counts from 1, and does not know when the
	// peers that it finds there were added.
	added = time.Time{}
	report("r2", 1, RemovedPeer{PeerStat: stat(kp.Public, 10), N: 1})
	counted("another start", 170)

	// Without asking for its configuration first.
	send := func(peers []wg.PeerStat, removed ...RemovedPeer) {
		t.Helper()
		must(svc.LocationReport(ctx, loc, Report{Version: "1.0.0", Implementation: "wireguard", Run: "r2", Peers: peers, Removed: removed}))
		now = now.Add(10 * time.Second)
		must(svc.recordHistory(ctx, now, true))
	}

	// Long after the worker was heard without it a key counts for nobody.
	for k, s := range svc.served[loc.ID] {
		if k == first {
			s.heard, s.told = time.Now().Add(-servedAfter), false
			svc.served[loc.ID][k] = s
		}
	}
	send([]wg.PeerStat{stat(kp.Public, 1)}, RemovedPeer{PeerStat: stat(first, 1000), N: 2})
	counted("long ago", 170)

	// The main server was started again: the worker removed the client while
	// it was away, and reports that before it asks for its configuration.
	svc.served, svc.removals, svc.remote, svc.locStatus = nil, nil, nil, nil
	svc.history.reset()
	send(nil, RemovedPeer{PeerStat: stat(kp.Public, 21), N: 3})
	counted("while the main server was away", 190)

	// A client that may not use the location any more counts once more.
	report("r2", 5)
	counted("there again", 195)
	must(svc.Store.SetLocationGroups(ctx, store.MainLocation, []string{""}))
	must(svc.SetClientLocations(ctx, current(), []string{store.MainLocation}))
	send([]wg.PeerStat{stat(kp.Public, 1<<20)})
	counted("as if it were connected", 195)
	send(nil, RemovedPeer{PeerStat: stat(kp.Public, 7), N: 4})
	counted("taken from the location", 197)
	send(nil, RemovedPeer{PeerStat: stat(kp.Public, 1<<20), N: 5})
	counted("again", 197)

	// Nor can a worker go on counting for a client that may use the
	// location, but whose access is off.
	must(svc.SetClientLocations(ctx, current(), nil))
	for name, off := range map[string]func(bool){
		"disabled": func(off bool) {
			_, err := svc.SetClientsEnabled(ctx, []*store.Client{current()}, !off, nil)
			must(err)
		},
		"its owner's account is": func(off bool) {
			u, err := svc.Store.GetUser(ctx, alice.ID)
			must(err)
			u.Disabled = off
			must(svc.Store.UpdateUser(ctx, u))
		},
	} {
		run := name
		sendAs := func(live int64, removed ...RemovedPeer) {
			t.Helper()
			var peers []wg.PeerStat
			if live > 0 {
				peers = append(peers, stat(kp.Public, live))
			}
			must(svc.LocationReport(ctx, loc, Report{Version: "1.0.0", Implementation: "wireguard", Run: run, Peers: peers, Removed: removed}))
			now = now.Add(10 * time.Second)
			must(svc.recordHistory(ctx, now, true))
		}
		given := func() {
			t.Helper()
			snap, err := svc.LocationSnapshot(ctx, loc)
			must(err)
			svc.NoteGiven(loc.ID, snap)
		}
		given()
		sendAs(1)
		is := movedBy(t, svc, store.UserSubject(alice.ID))
		off(true)
		sendAs(1 << 20)
		counted(name+": as if it were connected", is)
		// It was removed and added again before, and is still there.
		sendAs(5, RemovedPeer{PeerStat: stat(kp.Public, 11), N: 1})
		counted(name+": what it moved before", is+10)
		given()
		sendAs(0, RemovedPeer{PeerStat: stat(kp.Public, 12), N: 2}, RemovedPeer{PeerStat: stat(kp.Public, 3), N: 3})
		counted(name+": what it moved last", is+25)
		sendAs(5, RemovedPeer{PeerStat: stat(kp.Public, 1<<20), N: 4})
		run += "2"
		sendAs(5, RemovedPeer{PeerStat: stat(kp.Public, 1<<20), N: 1})
		counted(name+": again", is+25)

		// After a start of the main server nothing is known of before: once,
		// and for a while.
		svc.served, svc.removals, svc.remote, svc.locStatus, svc.givenFrom = nil, nil, nil, nil, nil
		svc.history.reset()
		given()
		sendAs(0, RemovedPeer{PeerStat: stat(kp.Public, 30), N: 2})
		after := movedBy(t, svc, store.UserSubject(alice.ID))
		if after == is+25 {
			t.Errorf("%s: not counted after a start", name)
		}
		sendAs(0, RemovedPeer{PeerStat: stat(kp.Public, 1<<20), N: 3})
		counted(name+": again after a start", after)
		delete(svc.served[loc.ID], kp.Public)
		svc.givenFrom[loc.ID] = time.Now().Add(-servedAfter)
		sendAs(0, RemovedPeer{PeerStat: stat(kp.Public, 1<<20), N: 4})
		counted(name+": long after a start", after)

		// On again it counts as before, and once more when it is off again,
		// also if the location did not hear of either.
		off(false)
		run += "3"
		given()
		sendAs(1)
		is = movedBy(t, svc, store.UserSubject(alice.ID))
		off(true)
		sendAs(0, RemovedPeer{PeerStat: stat(kp.Public, 3), N: 1})
		counted(name+": off again", is+2)
		off(false)
		sendAs(1)
		off(true)
		is = movedBy(t, svc, store.UserSubject(alice.ID))
		sendAs(0, RemovedPeer{PeerStat: stat(kp.Public, 4), N: 2})
		counted(name+": and once more", is+3)
		off(false)
	}

	// Another worker in its place begins with nothing.
	if svc.resetLocationStats(loc.ID); len(svc.served[loc.ID]) != 0 || svc.removals[loc.ID].n != 0 {
		t.Errorf("%v %v", svc.served, svc.removals)
	}
}
