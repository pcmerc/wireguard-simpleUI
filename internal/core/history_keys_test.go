package core

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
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
	w.must(w.say(run, seq, st, removed...))
}

func (w *contactWorld) say(run string, seq int64, st wg.PeerStat, removed ...RemovedPeer) error {
	w.Helper()
	err := w.svc.LocationReport(w.Context(), w.loc, Report{Version: "1.0.0", Implementation: "wireguard", Run: run, Seq: seq, Peers: []wg.PeerStat{st}, Removed: removed})
	w.count(false)
	return err
}

// late is send for a report that comes after a later one of its run.
func (w *contactWorld) late(run string, seq int64, st wg.PeerStat) {
	w.Helper()
	if err := w.say(run, seq, st); !errors.Is(err, ErrReportLate) {
		w.Errorf("report %d of %s: %v", seq, run, err)
	}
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
		w.late("r", 5, old)
		w.late("r", 6, w.stat)
		w.moves(1)
		w.send("r", 7, w.stat)
		w.moved("late", 53, 0, 0)

		// Another run found the peer there.
		w.moves(1)
		w.send("r2", 1, w.stat)
		w.late("r", 6, old)
		w.moves(1)
		w.send("r2", 2, w.stat)
		w.moved("late, from the run before", 55, 0, 0)

		// Another one began with an interface of its own, and moved more than
		// was moved before.
		w.stat.RxBytes, w.stat.Added = 0, time.Now()
		w.moves(80)
		w.send("r3", 1, w.stat)
		w.late("r2", 2, old)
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
		time.Sleep(time.Second)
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

// However often a client changes between two looks, all that it moves counts:
// it gets another key and its own again, or is made again.
func TestCountsManyChanges(t *testing.T) {
	for _, tt := range []struct{ keys, again int }{{5, 1}, {0, 19}, {3, 3}} {
		t.Run(fmt.Sprintf("%d keys, made again %d times", tt.keys, tt.again), func(t *testing.T) {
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
					must(svc.recordHistory(ctx, time.Now(), true))
				}
				alice, _, c := handedClient(t, svc)
				limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(1<<40, store.ActionCut, 0))
				key := c.PublicKey
				free, err := wg.GenerateKeyPair()
				must(err)
				look()
				time.Sleep(10 * time.Second)
				look()
				for range 5 {
					for range tt.keys {
						for _, k := range []string{free.Public, key} {
							c, err = svc.Store.GetClient(ctx, c.ID)
							must(err)
							must(svc.RotateKeys(ctx, c, k))
							time.Sleep(50 * time.Millisecond)
						}
					}
					time.Sleep(8 * time.Second)
					m.add(key, giB)
					for range tt.again {
						_, err = svc.DeleteClients(ctx, []*store.Client{c}, nil)
						must(err)
						c, err = svc.CreateClient(ctx, ClientInput{Name: "laptop", Enabled: true, Keepalive: -1, OwnerID: alice.ID, PublicKey: key}, "")
						must(err)
						time.Sleep(50 * time.Millisecond)
					}
					look()
				}
				if got := movedBy(t, svc, store.UserSubject(alice.ID)); got != 5*giB {
					t.Errorf("moved 5 GiB, counted %.2f", float64(got)/float64(giB))
				}
			})
		})
	}
}

// The same at a worker's location, where one report tells several last
// readings of a key.
func TestCountsManyChangesAtLocation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		free, err := wg.GenerateKeyPair()
		w.must(err)
		for range 5 {
			var removed []RemovedPeer
			for range 5 {
				for _, k := range []string{free.Public, w.key} {
					w.must(w.svc.RotateKeys(w.Context(), w.client(), k))
					w.ask()
					time.Sleep(50 * time.Millisecond)
				}
				w.moves(1)
				removed = append(removed, w.gone(0))
				w.stat.RxBytes, w.stat.Added = 0, time.Now()
			}
			w.off("deleted")
			w.there = false
			w.report(removed...)
			w.count(false)
			c, err := w.svc.CreateClient(w.Context(), ClientInput{Name: "again", Enabled: true, Keepalive: -1, OwnerID: w.alice.ID, PublicKey: w.key}, "")
			w.must(err)
			w.id, w.there, w.stat.Added = c.ID, true, time.Now()
			w.pass(10 * time.Second)
		}
		w.moved("many changes", 26, 0, 0)
	})
}

// A client gets a new key, its old one goes to another client of its owner, and
// the worker has no contact for a while after it said so.
func TestCountsPassedKeyWithoutContact(t *testing.T) {
	for _, gap := range []time.Duration{0, 50 * time.Second, 2 * time.Minute} {
		synctest.Test(t, func(t *testing.T) {
			w := newContactWorld(t)
			w.moves(499)
			w.pass(2 * time.Minute)
			free, err := wg.GenerateKeyPair()
			w.must(err)
			w.must(w.svc.RotateKeys(w.Context(), w.client(), free.Public))
			_, err = w.svc.CreateClient(w.Context(), ClientInput{Name: "second", Enabled: true, Keepalive: -1, OwnerID: w.alice.ID, PublicKey: w.key}, "")
			w.must(err)
			w.ask()
			other := wg.PeerStat{PublicKey: free.Public, Added: time.Now()}
			both := func() {
				w.must(w.svc.LocationReport(w.Context(), w.loc, Report{Version: "1.0.0", Implementation: "wireguard", Applied: w.has, Run: w.run, Peers: []wg.PeerStat{w.stat, other}}))
				w.count(true)
			}
			both()
			for d := gap; d > 0; d -= 10 * time.Second {
				time.Sleep(10 * time.Second)
				w.count(false)
			}
			for range 12 {
				time.Sleep(10 * time.Second)
				both()
			}
			w.moved(gap.String()+" without contact", 500, 0, 0)
		})
	}
}

// A worker reports to another server with the same database for a while, where
// its client is made again, and then to this one.
func TestCountsWorkerOfTwoServers(t *testing.T) {
	for _, again := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			w := newContactWorld(t)
			w.moves(99)
			w.pass(2 * time.Minute)
			one := w.svc
			cfg := *one.Cfg
			cfg.DataDir = t.TempDir()
			dev, err := wg.NewDevice("mock", "wg0", cfg.DataDir, false, one.Log)
			w.must(err)
			dev = wg.Counted(&meter{Device: dev, moved: map[string]int64{}}) // moves nothing itself
			two := &Service{Cfg: &cfg, Store: one.Store, Box: one.Box, Device: dev, Collector: wg.NewCollector(dev, time.Second, time.Hour, one.Log),
				Firewall: firewall.NewManager(firewall.NewMemoryRunner(), one.Log), Log: one.Log}
			w.must(two.Init(w.Context()))
			at := func(s *Service, d time.Duration) {
				for ; d > 0; d -= 10 * time.Second {
					w.svc = s
					w.pass(10 * time.Second)
					for _, o := range []*Service{one, two} {
						if o != s {
							o.Collector.Poll(w.Context())
							w.must(o.recordHistory(w.Context(), time.Now(), false))
						}
					}
				}
			}
			at(two, time.Minute)
			if again {
				w.again(w.alice, nil)
			}
			for range 5 {
				w.moves(10)
				at(two, time.Minute)
			}
			w.moved("at the second server", 150, 0, 0)
			at(one, 2*time.Minute)
			w.moves(1)
			at(one, time.Minute)
			w.moved("at the first server again", 151, 0, 0)
		})
	}
}

// A worker whose whole machine was set back to a snapshot is told that there
// were later reports, and goes on as another run. What it had moved then is not
// counted once more.
func TestCountsWorkerSetBack(t *testing.T) {
	t.Run("", func(t *testing.T) { countsSetBack(t, 0) })
	// Until something sets its clock.
	t.Run("clock behind", func(t *testing.T) { countsSetBack(t, 5*time.Minute) })
}

func countsSetBack(t *testing.T, behind time.Duration) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		w.stat.RxBytes, w.stat.Added, w.stat.AddedThere = 0, time.Now(), time.Now().Unix()
		run, seq := "r2", int64(0)
		say := func(n int) (late int) {
			for range n {
				time.Sleep(10 * time.Second)
				seq++
				w.moves(1)
				err := w.say(run, seq, w.stat)
				if errors.Is(err, ErrReportLate) {
					late, run, seq = late+1, "r3", 0 // as the worker does
					continue
				}
				w.must(err)
			}
			return late
		}
		say(20)
		then, thenSeq := w.stat, seq
		say(30)
		w.moved("before", 51, 0, 0)
		w.stat, seq = then, thenSeq
		w.stat.Added = w.stat.Added.Add(behind) // as statusRequest.report has it
		if late := say(10); late != 1 {
			t.Errorf("%d reports were late", late)
		}
		// All but what it moved until the first report that was taken in.
		w.moved("set back", 59, 0, 0)
	})
}

// Nothing is kept of the clients that are gone.
func TestLatestOfOpenConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		for range 20 {
			w.moves(1)
			w.pass(10 * time.Second)
			w.again(w.alice, nil)
		}
		w.off("deleted")
		w.pass(time.Hour)
		w.count(true)
		if n := len(w.svc.history.latest); n != 0 {
			t.Errorf("%d are left", n)
		}
	})
}

// Two accounts pass a key to each other more often between two readings than
// there are former clients of a key.
func TestCountsKeyOfTwo(t *testing.T) {
	for _, n := range []int{1, maxFormer - 1, maxFormer + 1, 2*maxFormer + 1} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				svc := mainService(t)
				m := &meter{Device: svc.Device, moved: map[string]int64{}}
				svc.Device = wg.Counted(m)
				svc.Collector = wg.NewCollector(svc.Device, 10*time.Second, time.Hour, svc.Log)
				alice, bob, c := handedClient(t, svc)
				limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(1<<50, store.ActionCut, 0))
				look := func() {
					svc.Collector.Poll(ctx)
					if err := svc.recordHistory(ctx, time.Now(), true); err != nil {
						t.Fatal(err)
					}
				}
				to := []*store.User{bob, alice}
				pass := func() {
					_, err := svc.DeleteClients(ctx, []*store.Client{c}, nil)
					if err == nil {
						c, err = svc.CreateClient(ctx, ClientInput{Name: "laptop", Enabled: true, Keepalive: -1, OwnerID: to[0].ID, PublicKey: c.PublicKey}, "")
					}
					if err != nil {
						t.Fatal(err)
					}
					slices.Reverse(to)
					time.Sleep(50 * time.Millisecond)
				}
				look()
				time.Sleep(10 * time.Second)
				look()
				before := movedBy(t, svc, store.UserSubject(alice.ID)) + movedBy(t, svc, store.UserSubject(bob.ID))
				for range 4 {
					pass()
					time.Sleep(8 * time.Second)
					m.add(c.PublicKey, giB)
					for range n {
						pass()
					}
					look()
				}
				look()
				if got := movedBy(t, svc, store.UserSubject(alice.ID)) + movedBy(t, svc, store.UserSubject(bob.ID)) - before; got != 4*giB {
					t.Errorf("%.2f of 4 GiB count", float64(got)/float64(giB))
				}
			})
		})
	}
}

// A client that is made again with its key after its record was saved, before
// its worker removed the peer: the record is not another server's.
func TestCountsMadeAgainThenNoContact(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		total := w.stat.RxBytes / giB
		use := func(gib int64, save bool) {
			time.Sleep(10 * time.Second)
			w.moves(gib)
			total += gib
			w.report()
			w.count(save)
		}
		use(10, true)
		use(10, false)
		key := w.key
		w.off("deleted")
		w.count(true)
		c, err := w.svc.CreateClient(w.Context(), ClientInput{Name: "again", Enabled: true, Keepalive: -1, OwnerID: w.alice.ID, PublicKey: key}, "")
		w.must(err)
		w.id = c.ID
		use(20, false)
		for range 12 { // no contact
			time.Sleep(10 * time.Second)
			w.count(false)
		}
		w.pass(2 * time.Minute)
		w.moved("made again", total, 0, 0)
	})
}
