package core

import (
	"context"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// restart stops the main server, which saves, and starts it again.
func (w *contactWorld) restart() {
	w.Helper()
	w.count(true)
	w.restarted()
	w.count(false)
}

// restarted leaves the service with what a new process knows.
func (w *contactWorld) restarted() {
	svc := w.svc
	svc.served, svc.givenFrom, svc.givenHash, svc.removals, svc.remote, svc.locStatus = nil, nil, nil, nil, nil, nil
	svc.history.reset()
}

// movedAs checks how many GiB counted for the client id itself.
func (w *contactWorld) movedAs(what, id string, want int64) {
	w.Helper()
	w.count(true)
	if got := movedBy(w.T, w.svc, store.ClientSubject(id)); got != want*giB {
		w.Errorf("%s: the client itself moved %.1f GiB, want %d", what, float64(got)/float64(giB), want)
	}
}

// A client that had moved something at a location gets the key of another one,
// while the location has no contact, and the main server starts again. What the
// other one ever moved with the key does not count for it.
func TestCountsUsedKeyAfterRestart(t *testing.T) {
	for name, gone := range map[string]bool{"still there": false, "removed": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newContactWorld(t)
				ctx := t.Context()
				phone, err := w.svc.CreateClient(ctx, ClientInput{Name: "phone", Enabled: true, Keepalive: -1, OwnerID: w.bob.ID}, "")
				w.must(err)
				other := wg.PeerStat{PublicKey: phone.PublicKey, Endpoint: "192.0.2.20:1"}
				both := func() {
					time.Sleep(10 * time.Second)
					w.ask()
					w.must(w.svc.LocationReport(ctx, w.loc, Report{Version: "1.0.0", Implementation: "wireguard", Applied: w.has, Run: "r", Peers: []wg.PeerStat{w.stat, other}}))
					w.count(false)
				}
				both()
				for range 8 {
					w.moves(5)
					other.RxBytes, other.LatestHandshake = other.RxBytes+giB/4, time.Now()
					both()
				}
				w.count(true)
				// No contact from here on.
				w.off("deleted")
				w.must(w.svc.RotateKeys(ctx, phone, w.key))
				w.pass0(2 * time.Minute)
				w.restart()
				w.pass0(time.Minute)
				if gone {
					w.must(w.svc.LocationReport(ctx, w.loc, Report{Version: "1.0.0", Implementation: "wireguard", Run: "r", Removed: []RemovedPeer{{w.stat, 1}}}))
					w.count(false)
					w.stat.RxBytes, w.stat.Added = 0, time.Now()
				}
				w.id = phone.ID
				w.pass(2 * time.Minute)
				w.moves(3)
				w.pass(time.Minute)
				w.moved("a used key", 41, 5, 0)
				w.movedAs("a used key", phone.ID, 5)
			})
		})
	}
}

// pass0 lets d pass without contact.
func (w *contactWorld) pass0(d time.Duration) {
	w.Helper()
	was := w.contact
	w.contact = false
	w.pass(d)
	w.contact = was
}

// A new client with the key of one that was disabled counts from the first
// moment, also for its own limit.
func TestCountsNewClientWithKeyOfDisabled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		w.off("disabled")
		w.pass(3 * time.Minute)
		w.off("another key")
		c, err := w.svc.CreateClient(t.Context(), ClientInput{Name: "again", Enabled: true, Keepalive: -1, OwnerID: w.bob.ID, PublicKey: w.key}, "")
		w.must(err)
		w.id = c.ID
		w.pass(10 * time.Second) // the worker gets it, and adds it
		w.stat.RxBytes, w.stat.Added, w.there = 0, time.Now(), true
		for range 3 {
			w.pass(10 * time.Second)
			w.moves(2)
		}
		w.pass(10 * time.Second)
		w.moved("made with the key", 1, 6, 0)
		w.movedAs("made with the key", c.ID, 6)
	})
}

// A worker was with one main server, then for long with another one that shares
// the database, where a client is deleted and made again with its key; soon
// after that it is back with the first. What the key moved meanwhile was
// counted, and does not count again.
func TestCountsMadeAgainThenOtherServer(t *testing.T) {
	for name, wait := range map[string]time.Duration{"soon": 20 * time.Second, "later": 2 * time.Minute} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newContactWorld(t)
				w.moves(9)
				w.pass(2 * time.Minute)
				one := w.svc
				cfg := *one.Cfg
				cfg.DataDir = t.TempDir()
				dev, err := wg.NewDevice("mock", "wg0", cfg.DataDir, false, one.Log)
				w.must(err)
				dev = wg.Counted(&meter{Device: dev, moved: map[string]int64{}})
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
				for _, id := range []string{"one", "two"} {
					w.must(one.Store.MarkRunning(w.Context(), &store.Instance{ID: id, Host: id, At: time.Now().Unix()}))
				}
				at(two, time.Minute)
				for range 10 {
					w.moves(10)
					at(two, time.Minute)
				}
				w.moved("at the second server", 110, 0, 0)
				w.again(w.alice, nil)
				at(two, wait)
				at(one, 3*time.Minute)
				w.moved("at the first server again", 110, 0, 0)
			})
		})
	}
}

// A client gets the key that another one had, at a location with contact, and
// uses it there first while the main server is off: that counts for it.
func TestCountsFirstUseOfUsedKeyWhileOff(t *testing.T) {
	for _, before := range []bool{false, true} { // used it before the stop, too
		t.Run(fmt.Sprintf("before=%v", before), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := newContactWorld(t)
				w.moves(9)
				w.pass(2 * time.Minute)
				w.again(w.bob, nil) // deleted, and made again for bob with its key
				w.pass(10 * time.Minute)
				bob := int64(5)
				if before {
					w.moves(1)
					w.pass(2 * time.Minute)
					bob = 6
				}
				w.count(true) // the stop
				for range 5 { // the worker serves on for some hours
					time.Sleep(time.Hour)
					w.moves(1)
				}
				w.restarted()
				w.count(false)
				w.pass(3 * time.Minute)
				w.moved("used while the server was off", 10, bob, 0)
			})
		})
	}
}

// A client that gets a key back which another one used meanwhile is not charged
// with what that one moved, also when the main server stops before it knows that
// the worker has the change.
func TestCountsKeyThereAndBack(t *testing.T) {
	for _, contact := range []bool{true, false} {
		for wait, alice := range map[time.Duration]int64{time.Second: 5, 2 * time.Minute: 8} {
			if !contact {
				alice = 5 // what is moved until the main server knows is nobody's
			}
			t.Run(fmt.Sprintf("contact=%v/%s", contact, wait), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					w := newContactWorld(t)
					w.moves(4)
					w.pass(2 * time.Minute)
					first := w.client()
					w.must(w.svc.RotateKeys(w.Context(), first, ""))
					w.again2(w.bob) // with the key that alice's had
					w.pass(5 * time.Minute)
					w.moves(9)
					w.pass(5 * time.Minute)
					w.contact = contact
					w.off("deleted")
					w.id = first.ID
					time.Sleep(time.Second)
					w.must(w.svc.RotateKeys(w.Context(), w.client(), w.key))
					w.pass(wait)
					w.count(true) // the stop
					time.Sleep(time.Hour)
					w.moves(3)
					w.restarted()
					w.count(false)
					w.contact = true
					w.pass(3 * time.Minute)
					w.count(true)
					w.moved("there and back", alice, 9, 0)
				})
			})
		}
	}
}

// quietMeter is a meter whose peers have a handshake only when they move something.
type quietMeter struct {
	*meter
	at map[string]time.Time
}

func (m *quietMeter) use(key string, n int64) { m.add(key, n); m.at[key] = time.Now() }

func (m *quietMeter) Peers(ctx context.Context) ([]wg.PeerStat, error) {
	list, err := m.meter.Peers(ctx)
	for i := range list {
		list[i].LatestHandshake = m.at[list[i].PublicKey]
	}
	return list, err
}

// As TestCountsUsedKeyAfterRestart, at the main server's own interface: what is
// moved with a used key while the server is off counts for who has it.
func TestCountsUsedKeyAtMainAfterRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		m := &quietMeter{meter: &meter{Device: w.svc.Device, moved: map[string]int64{}}, at: map[string]time.Time{}}
		starts := func() {
			w.svc.Device = wg.Counted(m)
			w.svc.Collector = wg.NewCollector(w.svc.Device, time.Second, time.Hour, w.svc.Log)
		}
		starts()
		w.pass(20 * time.Second)
		m.use(w.key, 9*giB)
		w.pass(2 * time.Minute)
		w.again(w.bob, nil)
		w.pass(5 * time.Minute)
		w.count(true)
		m.use(w.key, 5*giB) // while it is off
		time.Sleep(time.Hour)
		starts()
		w.restarted()
		w.must(w.svc.Sync(w.Context()))
		w.count(false)
		w.pass(3 * time.Minute)
		w.moved("at the main server", 10, 5, 0)
	})
}
