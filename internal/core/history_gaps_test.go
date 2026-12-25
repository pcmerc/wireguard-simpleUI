package core

import (
	"bytes"
	"context"
	"log/slog"
	"maps"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// What a client moved around the moment it got another owner counts for the
// last one only as long as it can be told to be of it.
func TestWhoMovedItAtHandover(t *testing.T) {
	const old, idle, fresh = 100, 40, 5000
	for name, tt := range map[string]struct {
		gap        time.Duration // without contact, from before the client got its new owner
		handshake  bool          // the device of the new owner connected in it
		restart    bool          // the service was started again in it
		alice, bob int64         // of what the first reading after it says
	}{
		"at once":                      {gap: 10 * time.Second, handshake: true, alice: fresh},
		"not used after a gap":         {gap: 4 * time.Hour}, // it can have been given to others in it
		"used after a gap":             {gap: 4 * time.Hour, handshake: true},
		"used after a start":           {gap: 4 * time.Hour, handshake: true, restart: true},
		"not used after a start":       {gap: 4 * time.Hour, restart: true},
		"used after a start of a blip": {gap: 5 * time.Second, handshake: true, restart: true, alice: fresh},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			svc := mainService(t)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			alice, bob, c := handedClient(t, svc)
			loc := join(t, svc, mkLocation(t, svc, "fra", ""), strings.Repeat("a", 64))
			limitClient(t, svc, c, dataLimit(1<<40, store.ActionCut, 0))
			limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(1<<40, store.ActionCut, 0))
			now := time.Now().Add(-time.Minute) // when the client is given to bob: a minute later
			var rx int64
			hs := now
			look := func(more int64) {
				t.Helper()
				rx += more
				must(svc.LocationReport(ctx, loc, Report{Version: "1.0.0", Implementation: "wireguard"}))
				svc.collectors()[loc.ID].Ingest([]wg.PeerStat{{PublicKey: c.PublicKey, Endpoint: "192.0.2.10:1", LatestHandshake: hs, RxBytes: rx}}, now)
				must(svc.recordHistory(ctx, now, true))
			}
			check := func(when string, a, b, all int64) {
				t.Helper()
				if x, y, z := movedBy(t, svc, store.UserSubject(alice.ID)), movedBy(t, svc, store.UserSubject(bob.ID)), movedBy(t, svc, store.ClientSubject(c.ID)); x != a || y != b || z != all {
					t.Errorf("%s: alice %d, bob %d, the client %d; want %d, %d, %d", when, x, y, z, a, b, all)
				}
			}
			look(idle)
			now = now.Add(10 * time.Second)
			look(old)
			check("before", old, 0, old)
			now = now.Add(50 * time.Second)
			c, err := svc.Store.GetClient(ctx, c.ID)
			must(err)
			give(t, svc, c, bob.ID)
			now = now.Add(tt.gap)
			if tt.handshake {
				hs = now.Add(-time.Second)
			}
			if tt.restart {
				svc.history.reset()
			}
			look(fresh)
			check("the first reading", old+tt.alice, tt.bob, old+fresh)
			hs, now = now.Add(5*time.Second), now.Add(10*time.Second)
			look(7)
			check("the next one", old+tt.alice, tt.bob+7, old+fresh+7)
		})
	}
}

// What a peer moved until it was removed is not lost when it is not known at
// that moment whether what was counted before was saved.
func TestUncertainSaveOfRemovedPeers(t *testing.T) {
	ctx := context.Background()
	for name, saved := range map[string]bool{"it was": true, "it was not": false} {
		t.Run(name, func(t *testing.T) {
			svc := mainService(t)
			m := &meter{Device: svc.Device, moved: map[string]int64{}}
			svc.Device = wg.Counted(m)
			svc.Collector = wg.NewCollector(svc.Device, time.Second, time.Hour, svc.Log)
			now := noonAhead()
			alice, _, c := handedClient(t, svc)
			limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(1<<40, store.ActionCut, 0))
			h := &svc.history
			look := func(save bool) {
				t.Helper()
				svc.Collector.Poll(ctx)
				now = now.Add(10 * time.Second)
				if err := svc.recordHistory(ctx, now, save); err != nil {
					t.Fatal(err)
				}
			}
			look(true)
			m.add(c.PublicKey, 100)
			look(false)
			if saved {
				// The answer was lost: the state is as before.
				was := h.historyState
				was.usage, was.changed, was.open = maps.Clone(h.usage), maps.Clone(h.changed), map[connKey]*openConn{}
				for k, o := range h.open {
					is := *o
					was.open[k] = &is
				}
				if err := svc.saveHistory(ctx, h, now); err != nil {
					t.Fatal(err)
				}
				was.clients, was.mark = h.clients, h.mark
				h.historyState = was
			} else {
				h.mark++
			}
			h.unsure = true
			m.add(c.PublicKey, 9<<30)
			kp, err := wg.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			cur, err := svc.Store.GetClient(ctx, c.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.RotateKeys(ctx, cur, kp.Public); err != nil {
				t.Fatal(err)
			}
			for range 3 {
				look(false)
			}
			m.add(kp.Public, 5)
			look(true)
			if got := movedBy(t, svc, store.UserSubject(alice.ID)); got != 9<<30+105 {
				t.Errorf("counted %d", got)
			}
		})
	}
}

// Nothing is counted for a time that is wrong for a moment.
func TestClockJumps(t *testing.T) {
	start := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	type at struct {
		up, wall time.Duration // since the start
		right    bool
	}
	const day = 24 * time.Hour
	for name, seq := range map[string][]at{
		"for a moment":     {{0, 0, true}, {10 * time.Second, day, false}, {20 * time.Second, day, false}, {30 * time.Second, 30 * time.Second, true}, {40 * time.Second, day, false}, {6 * time.Minute, 6 * time.Minute, true}},
		"set, or asleep":   {{0, 0, true}, {time.Minute, day, false}, {5 * time.Minute, day + 4*time.Minute, false}, {6 * time.Minute, day + 5*time.Minute, true}, {7 * time.Minute, day + 6*time.Minute, true}, {8 * time.Minute, 8 * time.Minute, false}},
		"back":             {{0, 0, true}, {time.Minute, -time.Hour, false}, {6 * time.Minute, -time.Hour, true}},
		"a little":         {{0, 0, true}, {time.Minute, 9 * time.Minute, true}, {2 * time.Minute, 3 * time.Minute, true}},
		"slowly":           {{0, 0, true}, {day, day + 9*time.Minute, true}, {2 * day, 2*day + 18*time.Minute, true}},
		"a long time off":  {{0, 0, true}, {3 * day, 3 * day, true}},
		"a jump while off": {{0, 0, true}, {3 * day, 5 * day, false}},
	} {
		var c clock
		for i, s := range seq {
			if got := c.right(start.Add(s.wall), s.up); got != s.right {
				t.Errorf("%s, %d: %t", name, i, got)
			}
		}
	}
}

// What clients moved until the service stops is saved, also when a backup
// does not come to an end.
func TestStopWhileBackupHangs(t *testing.T) {
	svc := mainService(t)
	tr := newTracker(t, svc)
	tr.now = time.Now().Add(-30 * time.Second)
	tr.restart(true)
	c := mkClient(t, svc, "laptop", "")
	tr.at(c, "192.0.2.1:1000", 1000, 1000)
	tr.step(20 * time.Second)
	tr.at(c, "192.0.2.1:1000", 6000, 8000)
	svc.Collector.Ingest([]wg.PeerStat{tr.peers[c.PublicKey]}, tr.now)
	svc.backups.running.Lock()
	defer svc.backups.running.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancel()
	svc.Shutdown(ctx)
	if ctx.Err() != nil {
		t.Error("no time was left for the last step")
	}
	conns, _, err := svc.Store.ListConnections(t.Context(), store.HistoryFilter{Scope: store.ClientScope{All: true}}, 10, 0)
	if err != nil || len(conns) != 1 || conns[0].RxBytes < 5000 || conns[0].TxBytes < 7000 {
		t.Errorf("%+v %v", conns, err)
	}
}

// A host without a clock of its own starts years back, until it has the time
// from the network: what is saved meanwhile would replace what was counted.
func TestClockNotSetAtStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		svc := mainService(t)
		var log bytes.Buffer
		svc.Log = slog.New(slog.NewTextHandler(&log, nil))
		if why, err := svc.countsAt(ctx, time.Now()); err != nil || why != "" {
			t.Errorf("before anything was saved: %q %v", why, err)
		}
		// Before the start it was a year later.
		c := mkClient(t, svc, "laptop", "")
		tr := newTracker(t, svc)
		tr.now = time.Now().AddDate(1, 2, 3)
		tr.restart(true)
		tr.at(c, "192.0.2.1:1000", 1000, 1000)
		tr.step(20 * time.Second)
		tr.at(c, "192.0.2.1:1000", 5000, 5000)
		tr.step(20 * time.Second)
		tr.restart(true)
		saved := func() int64 {
			t.Helper()
			at, err := svc.Store.HistorySaved(ctx)
			if err != nil {
				t.Fatal(err)
			}
			return at
		}
		before := saved()
		if before < tr.now.Add(-time.Minute).UnixNano() {
			t.Fatal("nothing was saved")
		}
		storetest.Exec(t, svc.Store, "INSERT INTO audit_log (id, at, actor_id, actor, action, target, details, ip) VALUES ('old', 1, '', '', 'old', '', '', '')")
		old := func() int {
			t.Helper()
			_, n, err := svc.Store.ListAudit(ctx, store.AuditFilter{Query: "old"}, 1, 0)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}

		start := time.Now()
		svc.counting, svc.purgeFrom = countClock{start: start}, start
		go svc.watchHistory(ctx)
		reads := func() {
			tr.now = time.Now()
			tr.at(c, "192.0.2.1:1000", 9000, 9000)
			svc.Collector.Ingest([]wg.PeerStat{tr.peers[c.PublicKey]}, tr.now)
		}
		time.Sleep(15 * time.Minute)
		reads()
		svc.purge(ctx)
		time.Sleep(15 * time.Minute)
		reads()
		svc.Shutdown(ctx)
		time.Sleep(20 * time.Minute)
		if saved() != before {
			t.Error("saved with a clock that is not set")
		}
		if old() != 1 {
			t.Error("old entries were deleted with a clock that is not set")
		}
		if n := strings.Count(log.String(), "what clients move is counted when it is set"); n != 1 {
			t.Errorf("said %d times: %s", n, log.String())
		}
		// It is set.
		if why, err := svc.countsAt(ctx, tr.now.AddDate(1, 3, 0)); err != nil || why != "" {
			t.Errorf("when it is set: %q %v", why, err)
		}
		svc.counting.mu.Lock()
		svc.counting.clock = clock{}
		svc.counting.mu.Unlock()
		// It never is: what was saved can be from a time when it was ahead.
		time.Sleep(10 * time.Minute)
		reads()
		time.Sleep(5 * time.Minute)
		if at := saved(); at < start.UnixNano() || at > time.Now().UnixNano() {
			t.Errorf("after an hour: saved at %v", time.Unix(0, at))
		}
		if svc.purge(ctx); old() != 0 {
			t.Error("old entries are not deleted any more")
		}
		stop()
		synctest.Wait()
	})
}

// When the service stops while the clock is wrong for a moment, what clients
// moved is not saved for that time.
func TestStopWhileTheClockIsWrong(t *testing.T) {
	svc := mainService(t)
	tr := newTracker(t, svc)
	tr.now = time.Now().Add(-30 * time.Second)
	tr.restart(true)
	c := mkClient(t, svc, "laptop", "")
	tr.at(c, "192.0.2.1:1000", 1000, 1000)
	tr.step(20 * time.Second)
	before, err := svc.Store.HistorySaved(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	svc.counting = countClock{start: now.Add(-time.Hour), clock: clock{wall: now.AddDate(0, 0, -40), up: time.Hour - time.Minute}}
	svc.Shutdown(t.Context())
	if at, err := svc.Store.HistorySaved(t.Context()); err != nil || at != before {
		t.Errorf("saved at %v, before at %v (%v)", at, before, err)
	}
	svc.counting = countClock{start: now.Add(-time.Hour), clock: clock{wall: now, up: time.Hour}}
	svc.Shutdown(t.Context())
	if at, err := svc.Store.HistorySaved(t.Context()); err != nil || at == before {
		t.Errorf("not saved with the right clock (%v)", err)
	}
}

// What was saved while the clock was ahead does not keep the server from
// counting for long when it is right again, now and after the next start.
func TestClockThatWasAhead(t *testing.T) {
	const ahead = 2 * time.Hour
	now := time.Now()
	for name, stopped := range map[string]bool{"set": false, "stopped and set": true} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			svc := mainService(t)
			counts := func(at time.Time) bool {
				t.Helper()
				why, err := svc.countsAt(ctx, at)
				if err != nil {
					t.Fatal(err)
				}
				return why == ""
			}
			c := mkClient(t, svc, "laptop", "")
			tr := newTracker(t, svc)
			tr.now = now.Add(ahead - 2*time.Minute)
			tr.at(c, "192.0.2.1:1000", 1000, 1000)
			tr.step(70 * time.Second)
			tr.at(c, "192.0.2.1:1000", 2000, 2000)
			tr.step(50 * time.Second)
			tr.peers = map[string]wg.PeerStat{} // nothing moves from here on
			start, wait := now.Add(-2*time.Minute), clockSettle
			svc.counting = countClock{start: start, clock: clock{wall: now.Add(ahead).Round(0), up: 2 * time.Minute}}
			if stopped {
				tr.restart(true)
				start, wait = now, clockUnset
				svc.counting = countClock{}
			}
			if counts(now) || counts(now.Add(wait-time.Second)) {
				t.Error("counts at once")
			}
			now := now.Add(wait)
			if !counts(now) {
				t.Fatalf("does not count %v after the clock is right", wait)
			}
			tr.now = now
			tr.step(historySave + time.Second)
			tr.step(20 * time.Second)
			if at, err := svc.Store.HistorySaved(ctx); err != nil || at < now.UnixNano() || at > tr.now.UnixNano() {
				t.Errorf("saved at %v, not after %v: %v", time.Unix(0, at), now, err)
			}
			tr.at(c, "192.0.2.1:1000", 5000, 5000)
			tr.step(20 * time.Second)
			tr.restart(true)
			svc.counting = countClock{}
			if !counts(tr.now) {
				t.Error("does not count after the next start")
			}
			if rx, _ := tr.used(c); rx != 4000 { // since the first reading
				t.Errorf("counted %d", rx)
			}
		})
	}
}
