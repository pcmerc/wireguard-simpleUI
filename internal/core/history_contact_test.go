package core

import (
	"context"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

const giB = int64(1) << 30

// contactWorld is a main server that counts as in reality, and a worker whose
// contact the test takes away.
type contactWorld struct {
	*testing.T
	svc              *Service
	loc              *store.Location
	alice, bob, dora *store.User
	key              string // of the only client
	id               string
	stat             wg.PeerStat
	contact          bool
	there            bool // the peer is on the worker's interface
	asks             bool // for its configuration, before each report
	run              string
	n                int64
	has              string // the hash of its configuration
}

func newContactWorld(t *testing.T) *contactWorld {
	svc := mainService(t)
	svc.Device = wg.Counted(&meter{Device: svc.Device, moved: map[string]int64{}}) // moves nothing itself
	svc.Collector = wg.NewCollector(svc.Device, time.Second, time.Hour, svc.Log)
	alice, bob, c := handedClient(t, svc)
	w := &contactWorld{T: t, svc: svc, alice: alice, bob: bob, dora: &store.User{Username: "dora", Role: "user"}, key: c.PublicKey, id: c.ID, contact: true, there: true, asks: true, run: "r"}
	w.stat = wg.PeerStat{PublicKey: w.key, Endpoint: "192.0.2.10:1"}
	w.loc = join(t, svc, mkLocation(t, svc, "fra", ""), strings.Repeat("a", 64))
	w.must(svc.Store.CreateUser(t.Context(), w.dora))
	limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(1<<40, store.ActionCut, 0))
	w.pass(20 * time.Second)
	w.moves(1)
	w.pass(20 * time.Second)
	return w
}

func (w *contactWorld) must(err error) {
	w.Helper()
	if err != nil {
		w.Fatal(err)
	}
}

func (w *contactWorld) client() *store.Client {
	w.Helper()
	c, err := w.svc.Store.GetClient(w.Context(), w.id)
	w.must(err)
	return c
}

// ask gives the worker its configuration, and returns whether the peer is in it.
func (w *contactWorld) ask() (has bool) {
	w.Helper()
	snap, err := w.svc.LocationSnapshot(w.Context(), w.loc)
	w.must(err)
	w.svc.NoteGiven(w.loc.ID, snap)
	w.has = snap.Hash()
	w.svc.NoteHash(w.loc.ID, w.has)
	for _, p := range snap.Peers {
		has = has || p.PublicKey == w.key
	}
	return has
}

func (w *contactWorld) report(removed ...RemovedPeer) {
	w.Helper()
	r := Report{Version: "1.0.0", Implementation: "wireguard", Applied: w.has, Run: w.run, Removed: removed}
	if w.there {
		r.Peers = []wg.PeerStat{w.stat}
	}
	w.must(w.svc.LocationReport(w.Context(), w.loc, r))
}

func (w *contactWorld) gone(gib int64) RemovedPeer {
	w.n++
	st := w.stat
	if gib > 0 {
		st.RxBytes = gib * giB
	}
	return RemovedPeer{st, w.n}
}

func (w *contactWorld) count(save bool) {
	w.Helper()
	w.svc.Collector.Poll(w.Context())
	w.must(w.svc.recordHistory(w.Context(), time.Now(), save))
}

// pass lets d pass, with a reading every 10 seconds, or fewer in a longer time.
func (w *contactWorld) pass(d time.Duration) {
	w.Helper()
	step := max(10*time.Second, d/100)
	for ; d > 0; d -= step {
		time.Sleep(step)
		if w.contact {
			var removed []RemovedPeer
			if w.asks && !w.ask() && w.there {
				removed, w.there = append(removed, w.gone(0)), false
			}
			w.report(removed...)
		}
		w.count(false)
	}
}

func (w *contactWorld) moves(gib int64) {
	w.stat.RxBytes += gib * giB
	w.stat.LatestHandshake = time.Now()
}

func (w *contactWorld) give(u *store.User) {
	w.Helper()
	give(w.T, w.svc, w.client(), u.ID)
}

// off cuts the client off in one of the ways there are.
func (w *contactWorld) off(how string) {
	w.Helper()
	ctx := w.Context()
	c := w.client()
	var err error
	switch how {
	case "disabled":
		_, err = w.svc.SetClientsEnabled(ctx, []*store.Client{c}, false, nil)
	case "deleted":
		_, err = w.svc.DeleteClients(ctx, []*store.Client{c}, nil)
	case "another key":
		err = w.svc.RotateKeys(ctx, c, "")
	case "its owner's account is disabled":
		var u *store.User
		if u, err = w.svc.Store.GetUser(ctx, c.OwnerID); err == nil {
			u.Disabled = true
			if err = w.svc.Store.UpdateUser(ctx, u); err == nil {
				err = w.svc.Sync(ctx)
			}
		}
	default:
		w.Fatal(how)
	}
	w.must(err)
}

// moved checks how many GiB counted for each owner.
func (w *contactWorld) moved(what string, alice, bob, dora int64) {
	w.Helper()
	w.count(true)
	for _, x := range []struct {
		u    *store.User
		want int64
	}{{w.alice, alice}, {w.bob, bob}, {w.dora, dora}} {
		if got := movedBy(w.T, w.svc, store.UserSubject(x.u.ID)); got != x.want*giB {
			w.Errorf("%s: %s moved %.1f GiB, want %d", what, x.u.Username, float64(got)/float64(giB), x.want)
		}
	}
}

// What a client moved while its worker had no contact counts for the owner it
// had all the time, and for none when it got another one in it: nobody can
// tell then what was moved by whom.
func TestMovedWithoutContact(t *testing.T) {
	for name, tt := range map[string]struct {
		do               func(w *contactWorld)
		alice, bob, dora int64 // besides what alice moved before
	}{
		"not given to anyone": {func(w *contactWorld) {
			w.moves(50)
		}, 50, 0, 0},
		"another key and back": {func(w *contactWorld) {
			key := w.client().PublicKey
			w.off("another key")
			w.moves(50)
			w.must(w.svc.RotateKeys(w.Context(), w.client(), key))
		}, 50, 0, 0},
		"deleted, and another client gets its key": {func(w *contactWorld) {
			w.moves(50)
			w.pass(time.Hour)
			w.off("deleted")
			c, err := w.svc.CreateClient(w.Context(), ClientInput{Name: "new", Enabled: true, Keepalive: -1, OwnerID: w.bob.ID, PublicKey: w.key}, "")
			w.must(err)
			w.id = c.ID
		}, 0, 0, 0},
		"given away, then used": {func(w *contactWorld) {
			w.give(w.bob)
			w.pass(4 * time.Hour)
			w.moves(50)
		}, 0, 0, 0},
		"used, then given away": {func(w *contactWorld) {
			w.moves(50)
			w.pass(time.Hour)
			w.give(w.bob)
		}, 0, 0, 0},
		"given away, used, disabled": {func(w *contactWorld) {
			w.give(w.bob)
			w.pass(4 * time.Hour)
			w.moves(50)
			w.pass(time.Minute)
			w.off("disabled")
		}, 0, 0, 0},
		"given away, used, deleted": {func(w *contactWorld) {
			w.give(w.bob)
			w.pass(4 * time.Hour)
			w.moves(50)
			w.pass(time.Minute)
			w.off("deleted")
		}, 0, 0, 0},
		"given away, used, given another key": {func(w *contactWorld) {
			w.give(w.bob)
			w.pass(4 * time.Hour)
			w.moves(50)
			w.pass(time.Minute)
			w.off("another key")
		}, 0, 0, 0},
		"given away twice": {func(w *contactWorld) {
			w.give(w.bob)
			w.pass(4 * time.Hour)
			w.moves(50)
			w.pass(time.Minute)
			w.give(w.dora)
		}, 0, 0, 0},
		"given away before, not used until then, given away again": {func(w *contactWorld) {
			w.contact = true
			w.give(w.bob)
			w.pass(time.Minute)
			w.contact = false
			w.pass(4 * time.Hour)
			w.moves(50)
			w.pass(time.Minute)
			w.give(w.dora)
			w.pass(time.Hour)
		}, 0, 0, 0},
		"given away before, deleted": {func(w *contactWorld) {
			w.contact = true
			w.give(w.bob)
			w.pass(time.Minute)
			w.contact = false
			w.pass(4 * time.Hour)
			w.moves(50)
			w.pass(time.Minute)
			w.off("deleted")
		}, 0, 50, 0},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newContactWorld(t)
				w.contact = false
				tt.do(w)
				w.pass(20 * time.Second)
				w.contact = true
				w.pass(30 * time.Second)
				w.moved("when it had contact again", 1+tt.alice, tt.bob, tt.dora)
			})
		})
	}
}

// A client that is made with the key that another one had does not begin with
// what that one moved.
func TestMovedByLastClientOfKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		w.stat.Added = time.Now()
		w.pass(20 * time.Second)
		w.off("deleted")
		c, err := w.svc.CreateClient(t.Context(), ClientInput{Name: "new", Enabled: true, Keepalive: -1, OwnerID: w.bob.ID, PublicKey: w.key}, "")
		w.must(err)
		w.id = c.ID
		w.pass(time.Minute)
		w.moves(5)
		w.pass(time.Minute)
		w.moved("made anew", 1, 5, 0)
	})
}

// A client that is deleted when it is not known whether the last save worked
// is not counted again.
func TestDeletedAfterLostAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		w.stat.Added = time.Now()
		w.moves(50)
		w.pass(time.Minute)
		w.count(true)
		w.svc.history.unsure = true // it was saved, but the answer was lost
		w.off("deleted")
		w.moves(2)
		w.pass(time.Minute)
		w.moved("deleted", 53, 0, 0)
	})
}

// What a client moved last counts for the owner it has, also when its worker
// was given its configuration before it was.
func TestMovedLastByNewOwner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		w.asks = false
		w.give(w.bob)
		w.pass(time.Minute)
		w.moves(2)
		w.pass(time.Minute)
		w.moves(3)
		w.off("disabled")
		w.asks = true
		w.pass(30 * time.Second)
		w.moved("disabled", 1, 5, 0)
	})
}

// A client is not seen connected for its new owner before its device sent
// something: until then the address can be that of the last owner's device.
func TestConnectedAfterHandover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		addresses := func() (out []string) {
			t.Helper()
			w.count(true)
			list, _, err := w.svc.Store.ListConnections(t.Context(), store.HistoryFilter{Scope: store.ClientScope{OwnerID: w.bob.ID}}, 10, 0)
			w.must(err)
			for _, c := range list {
				out = append(out, c.Address)
			}
			return out
		}
		w.give(w.bob)
		w.pass(time.Minute)
		w.moves(0)
		w.pass(time.Minute)
		if got := addresses(); len(got) != 0 {
			t.Errorf("connected before it sent something: %v", got)
		}
		w.stat.Endpoint = "198.51.100.7:1"
		w.moves(1)
		w.pass(time.Minute)
		if got := addresses(); !slices.Equal(got, []string{"198.51.100.7"}) {
			t.Errorf("connected: %v", got)
		}
	})
}

// What a device moves counts for its owner some minutes after it was given to
// them, whatever its worker says of its last handshake.
func TestMovedWithOldHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		w.give(w.bob)
		w.pass(time.Minute)
		for range 20 {
			w.moves(1)
			w.stat.LatestHandshake = time.Now().Add(-30 * time.Minute)
			w.pass(time.Minute)
		}
		w.moved("a worker whose clock is behind", 1+4, 16, 0)
	})
}

// A worker loses contact just when it was to hear that a client is off: it
// goes on serving it, and that counts whenever it has contact again.
func TestMovedUntilOffIsHeard(t *testing.T) {
	for _, how := range []string{"disabled", "its owner's account is disabled", "deleted", "another key"} {
		for _, gap := range []time.Duration{10 * time.Minute, 5 * time.Hour} {
			t.Run(how+" "+gap.String(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					w := newContactWorld(t)
					w.off(how)
					w.ask() // the answer does not arrive
					w.contact = false
					w.pass(gap / 2)
					w.moves(50)
					w.pass(gap / 2)
					w.contact = true
					w.pass(30 * time.Second)
					w.moved("when it had contact again", 51, 0, 0)
					w.report(w.gone(1000))
					w.moved("told again", 51, 0, 0)
				})
			})
		}
	}
}

// A worker can say what a client that is off moved last once, and only for a
// while after a start of the main server, also when it does not ask for its
// configuration.
func TestLastReadingsAreFew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		w.off("disabled")
		var all []RemovedPeer
		for range 100 {
			all = append(all, w.gone(2))
		}
		w.there = false
		w.report(all...)
		// The first goes on from the 1 GiB before.
		w.moved("a hundred in one report", 1+1+2*(maxLastReadings-1), 0, 0)
		w.report(w.gone(1000))
		w.moved("once more", 8, 0, 0)

		// It has a while for that after the first report without it.
		w = newContactWorld(t)
		w.off("disabled")
		w.there = false
		w.report()
		time.Sleep(servedAfter)
		w.report(w.gone(1000))
		w.moved("long after it was off", 1, 0, 0)

		w = newContactWorld(t)
		w.off("disabled")
		restart := func() {
			w.count(true)
			w.svc.served, w.svc.givenFrom, w.svc.removals, w.svc.remote, w.svc.locStatus = nil, nil, nil, nil, nil
			w.svc.history.reset()
			w.count(true)
		}
		restart()
		w.there = false
		w.report()
		time.Sleep(servedAfter)
		w.ask()
		w.report(w.gone(1000))
		w.moved("some time after a start", 1, 0, 0)
	})
}

// A client that is new when it is not known whether the last save worked
// counts from its beginning.
func TestNewClientAfterLostAnswer(t *testing.T) {
	ctx := context.Background()
	synctest.Test(t, func(t *testing.T) {
		svc := mainService(t)
		m := &meter{Device: svc.Device, moved: map[string]int64{}}
		svc.Device = wg.Counted(m)
		svc.Collector = wg.NewCollector(svc.Device, time.Second, time.Hour, svc.Log)
		alice, _, _ := handedClient(t, svc)
		limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(1<<40, store.ActionCut, 0))
		look := func(save bool) {
			t.Helper()
			time.Sleep(10 * time.Second)
			svc.Collector.Poll(ctx)
			if err := svc.recordHistory(ctx, time.Now(), save); err != nil {
				t.Fatal(err)
			}
		}
		look(true)
		svc.history.unsure = true // it was saved, but the answer was lost
		time.Sleep(time.Second)
		kp, err := wg.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.CreateClient(ctx, ClientInput{Name: "new", Enabled: true, Keepalive: -1, OwnerID: alice.ID, PublicKey: kp.Public}, ""); err != nil {
			t.Fatal(err)
		}
		m.add(kp.Public, 5*giB)
		look(false)
		look(true)
		if got := movedBy(t, svc, store.UserSubject(alice.ID)); got != 5*giB {
			t.Errorf("%d, want %d", got, 5*giB)
		}
	})
}
