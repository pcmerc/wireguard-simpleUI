package core

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// A client that is deleted and made again between any two looks, with the same
// key or another one, does not lose what it moved: its owner's limit holds.
func TestCountsClientMadeAgain(t *testing.T) {
	for name, other := range map[string]bool{"the same key": false, "another key": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				svc := mainService(t)
				m := &meter{Device: svc.Device, moved: map[string]int64{}}
				svc.Device = wg.Counted(m)
				svc.Collector = wg.NewCollector(svc.Device, 10*time.Second, time.Hour, svc.Log)
				must := func(err error) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
				}
				look := func() {
					t.Helper()
					svc.Collector.Poll(ctx)
					must(svc.recordHistory(ctx, time.Now(), false))
				}
				alice, _, c := handedClient(t, svc)
				limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(5*giB, store.ActionCut, 0))
				look()
				moved, cut := int64(0), false
				for range 12 {
					time.Sleep(9 * time.Second)
					if ps, err := svc.Device.Peers(ctx); err != nil {
						t.Fatal(err)
					} else if len(ps) == 1 {
						m.add(c.PublicKey, giB)
						moved++
					} else {
						cut = true
					}
					_, err := svc.DeleteClients(ctx, []*store.Client{c}, nil)
					must(err)
					key := c.PublicKey
					if other {
						kp, err := wg.GenerateKeyPair()
						must(err)
						key = kp.Public
					}
					c, err = svc.CreateClient(ctx, ClientInput{Name: "laptop", Enabled: true, Keepalive: -1, OwnerID: alice.ID, PublicKey: key}, "")
					must(err)
					time.Sleep(time.Second)
					look()
					must(svc.watchBandwidth(ctx))
				}
				must(svc.recordHistory(ctx, time.Now(), true))
				if got := movedBy(t, svc, store.UserSubject(alice.ID)); got != moved*giB || !cut || moved > 6 {
					t.Errorf("moved %d GiB, counted %.2f, cut off: %t", moved, float64(got)/float64(giB), cut)
				}
			})
		})
	}
}

// again deletes the only client and makes it again with its key a second
// later, for owner. The peer stays on the worker's interface.
func (w *contactWorld) again(owner *store.User, between func()) {
	w.Helper()
	w.off("deleted")
	if between != nil {
		between()
	}
	time.Sleep(time.Second)
	c, err := w.svc.CreateClient(w.Context(), ClientInput{Name: "again", Enabled: true, Keepalive: -1, OwnerID: owner.ID, PublicKey: w.key}, "")
	w.must(err)
	w.id = c.ID
}

// The counters of a peer go on when another client gets its key: what was moved
// before counts once, and for the one that moved it.
func TestCountsKeyOfAnotherClient(t *testing.T) {
	for name, between := range map[string]bool{"at once": false, "after a report": true} {
		for _, other := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					w := newContactWorld(t)
					for range 5 {
						w.moves(10)
						w.pass(10 * time.Second)
					}
					w.moves(3) // since the last reading
					owner := w.alice
					if other {
						owner = w.bob
					}
					w.again(owner, func() {
						if between { // the worker did not ask for its configuration yet
							w.report()
							w.count(false)
						}
					})
					w.pass(30 * time.Second)
					w.moves(7)
					w.pass(time.Minute)
					if other {
						w.moved("the key of another owner's client", 54, 7, 0)
					} else {
						w.moved("made again", 61, 0, 0)
					}
				})
			})
		}
	}
}

// Two clients that get each other's key.
func TestCountsSwappedKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		svc := mainService(t)
		m := &meter{Device: svc.Device, moved: map[string]int64{}}
		svc.Device = wg.Counted(m)
		svc.Collector = wg.NewCollector(svc.Device, 10*time.Second, time.Hour, svc.Log)
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		look := func(d time.Duration) {
			t.Helper()
			for ; d > 0; d -= 10 * time.Second {
				time.Sleep(10 * time.Second)
				svc.Collector.Poll(ctx)
				must(svc.recordHistory(ctx, time.Now(), true))
			}
		}
		alice, bob, a := handedClient(t, svc)
		limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(1<<40, store.ActionCut, 0))
		b, err := svc.CreateClient(ctx, ClientInput{Name: "b", Enabled: true, Keepalive: -1, OwnerID: bob.ID}, "")
		must(err)
		look(10 * time.Second)
		m.add(a.PublicKey, 100*giB)
		m.add(b.PublicKey, 30*giB)
		look(10 * time.Second)
		ka, kb := a.PublicKey, b.PublicKey
		free, err := wg.GenerateKeyPair()
		must(err)
		must(svc.RotateKeys(ctx, a, free.Public))
		must(svc.RotateKeys(ctx, b, ka))
		must(svc.RotateKeys(ctx, a, kb))
		look(2 * time.Minute)
		m.add(ka, 5*giB) // bob's now
		m.add(kb, 2*giB)
		look(10 * time.Second)
		for u, want := range map[*store.User]int64{alice: 102, bob: 35} {
			if got := movedBy(t, svc, store.UserSubject(u.ID)); got != want*giB {
				t.Errorf("%s: %.2f GiB, want %d", u.Username, float64(got)/float64(giB), want)
			}
		}
	})
}

// send reports st in the worker's run, as its report seq.
func (w *contactWorld) send(run string, seq int64, st wg.PeerStat, removed ...RemovedPeer) {
	w.Helper()
	w.must(w.svc.LocationReport(w.Context(), w.loc, Report{Version: "1.0.0", Implementation: "wireguard", Run: run, Seq: seq, Peers: []wg.PeerStat{st}, Removed: removed}))
	w.count(false)
}

// A report that comes after a later one says nothing, also when the worker's
// program was started again in between.
func TestLateReport(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		w.moves(50)
		w.send("r", 5, w.stat)
		old := w.stat
		w.moves(1)
		w.send("r", 6, w.stat)
		time.Sleep(10 * time.Second)
		w.send("r", 5, old)
		w.send("r", 6, w.stat)
		w.moves(1)
		w.send("r", 7, w.stat)
		w.moved("late", 53, 0, 0)

		// Another run found the peer there.
		w.moves(1)
		w.send("r2", 1, w.stat)
		w.send("r", 6, old)
		w.moves(1)
		w.send("r2", 2, w.stat)
		w.moved("late, from the run before", 55, 0, 0)

		// Another one began with an interface of its own, and moved more than
		// was moved before.
		w.stat.RxBytes, w.stat.Added = 0, time.Now()
		w.moves(80)
		w.send("r3", 1, w.stat)
		w.send("r2", 2, old)
		w.moved("made anew", 135, 0, 0)

		// Those of an earlier version have no number.
		w.stat.Added = time.Time{}
		w.moves(1)
		w.send("old", 0, w.stat)
		w.moves(1)
		w.send("old", 0, w.stat)
		w.moved("an earlier version", 137, 0, 0)
	})
}

// When the state of a worker was copied to another host and both run, what
// each of them counts is counted once.
func TestCopiedWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		w.moves(50)
		removed := w.gone(0) // and added again
		w.stat.RxBytes, w.stat.Added = 0, time.Now()
		w.moves(10)
		w.send("r", 1, w.stat, removed)
		first, other := w.stat, w.stat
		other.RxBytes, other.Added = giB, time.Now()
		for i := range int64(20) {
			time.Sleep(5 * time.Second)
			w.send("r2", i+1, other)
			time.Sleep(5 * time.Second)
			w.send("r", i+2, first, RemovedPeer{first, 1}) // and what it said before
		}
		w.moved("copied", 62, 0, 0)
	})
}
