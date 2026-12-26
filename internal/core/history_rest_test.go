package core

import (
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// The program of a worker starts again and finds the peers as they were. By
// this server's clock they were added a moment earlier or later each time.
func TestCountsWorkerRestartedClocksApart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		w.stat.RxBytes = 0
		added := time.Now()
		w.stat.AddedThere = 900_000
		for i := range int64(40) {
			time.Sleep(10 * time.Second)
			w.moves(1)
			w.stat.Added = added.Add(time.Duration(i%3-1) * time.Second)
			run := "r2"
			if i >= 20 {
				run = "r3"
			}
			w.send(run, i%20+1, w.stat)
		}
		w.moved("the worker started again", 41, 0, 0)
	})
}

// A worker of an earlier version does not say when it added a peer. When its
// interface was made anew the counters begin at 0, and all of it counts.
func TestCountsOldWorkerInterfaceAnew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		w.moves(20)
		w.pass(20 * time.Second)
		w.stat.RxBytes = 0
		w.moves(5)
		w.pass(20 * time.Second)
		w.moved("made anew", 26, 0, 0)
	})
}

// A worker that had no contact for a while is back, and its counters are read
// again. Those of the main server, which are not saved yet, stay as they are.
func TestCountsMainWhenWorkerIsBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		m := &meter{Device: w.svc.Device, moved: map[string]int64{}}
		w.svc.Device = wg.Counted(m)
		w.svc.Collector = wg.NewCollector(w.svc.Device, time.Second, time.Hour, w.svc.Log)
		w.pass(20 * time.Second)
		w.contact = false
		moved := int64(1)
		for i := range 40 {
			m.add(w.key, giB)
			moved++
			w.contact = i%10 > 7 // for 20 seconds, after 80 without
			w.pass(10 * time.Second)
		}
		w.moved("at the main server", moved, 0, 0)
	})
}

// The addresses of so many connections in one day are recorded for a client at a
// location. The next day begins anew.
func TestHistoryLimitEndsWithDay(t *testing.T) {
	svc := mainService(t)
	c := mkClient(t, svc, "laptop", "")
	tr := newTracker(t, svc)
	for i := range maxNewConnections + 5 {
		tr.at(c, fmt.Sprintf("198.51.%d.%d:1", 100+i/200, i%200), int64(i+1)*10, 10)
		tr.step(time.Second)
	}
	n := len(tr.connections(store.HistoryFilter{}))
	tr.step(25 * time.Hour)
	tr.at(c, "203.0.113.7:1000", 1<<20, 10)
	tr.step(time.Second)
	all := tr.connections(store.HistoryFilter{})
	if n < maxNewConnections || n > maxNewConnections+1 || len(all) != n+1 {
		t.Errorf("%d connections on the first day, %d with the next", n, len(all))
	}
	if !slices.ContainsFunc(all, func(c *store.Connection) bool { return c.Address == "203.0.113.7" }) {
		t.Error("the address of the next day is not recorded")
	}
}

// A key is another owner's client's for a moment, while its location has no
// contact and does not hear of that. What was moved with it is not that one's.
func TestCountsKeyLentWithoutContact(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		w.contact = false
		w.moves(10)
		w.pass(30 * time.Second)
		w.off("another key")
		laptop := w.id
		w.again2(w.bob)
		w.pass(30 * time.Second)
		w.off("deleted")
		w.pass(30 * time.Second)
		w.contact, w.id, w.there = true, laptop, false
		w.ask()
		w.report(w.gone(0))
		w.count(false)
		w.moved("lent", 11, 0, 0)
	})
}

// again2 makes another client with the key, for owner.
func (w *contactWorld) again2(owner *store.User) {
	w.Helper()
	c, err := w.svc.CreateClient(w.Context(), ClientInput{Name: "other", Enabled: true, Keepalive: -1, OwnerID: owner.ID, PublicKey: w.key}, "")
	w.must(err)
	w.id = c.ID
}

// A client that is given to someone else before it was ever used counts for
// that one from the first byte.
func TestCountsFirstUseAfterHandover(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := newContactWorld(t)
		kp, err := wg.GenerateKeyPair()
		w.must(err)
		w.off("deleted")
		w.pass(20 * time.Second)
		w.key, w.stat, w.there = kp.Public, wg.PeerStat{PublicKey: kp.Public}, true
		w.again2(w.alice)
		w.pass(3 * time.Minute)
		w.give(w.bob)
		w.stat.Endpoint = "192.0.2.10:1"
		w.moves(5)
		w.pass(time.Minute)
		w.moved("never used before", 1, 5, 0)
	})
}
