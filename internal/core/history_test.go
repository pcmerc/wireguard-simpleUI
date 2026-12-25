package core

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// tracker feeds the main server's statistics to the history.
type tracker struct {
	t   *testing.T
	svc *Service
	now time.Time
	// peers are the statistics of the next step.
	peers map[string]wg.PeerStat
}

// noonAhead is when tests that go on in time begin: in the middle of a day, so
// that they do not cross into the next, and hours after the time that it is. The
// service notes that one when a client is made or gets another owner, which was
// not after what a test does then.
func noonAhead() time.Time {
	now := time.Now().UTC()
	noon := now.Truncate(24 * time.Hour).Add(12 * time.Hour)
	if noon.Sub(now) < 3*time.Hour {
		noon = noon.Add(24 * time.Hour)
	}
	if noon.Month() != now.Month() { // what is counted then is not of this month
		return now.Add(noon.Add(-12*time.Hour).Sub(now) / 2)
	}
	return noon
}

func newTracker(t *testing.T, svc *Service) *tracker {
	return &tracker{t: t, svc: svc, now: noonAhead(), peers: map[string]wg.PeerStat{}}
}

// at makes c connected from endpoint, with the counters rx and tx.
func (tr *tracker) at(c *store.Client, endpoint string, rx, tx int64) {
	tr.peers[c.PublicKey] = wg.PeerStat{PublicKey: c.PublicKey, Endpoint: endpoint, LatestHandshake: tr.now, RxBytes: rx, TxBytes: tx}
}

func (tr *tracker) step(d time.Duration) {
	tr.t.Helper()
	var all []wg.PeerStat
	for _, p := range tr.peers {
		all = append(all, p)
	}
	tr.svc.Collector.Ingest(all, tr.now)
	if err := tr.svc.recordHistory(context.Background(), tr.now, false); err != nil {
		tr.t.Fatal(err)
	}
	tr.now = tr.now.Add(d)
}

// restart forgets the state in memory, after it was saved or not.
func (tr *tracker) restart(save bool) {
	tr.t.Helper()
	if save {
		if err := tr.svc.recordHistory(context.Background(), tr.now, true); err != nil {
			tr.t.Fatal(err)
		}
	}
	tr.svc.history.historyState = historyState{}
}

func (tr *tracker) connections(f store.HistoryFilter) []*store.Connection {
	tr.t.Helper()
	if err := tr.svc.recordHistory(context.Background(), tr.now, true); err != nil {
		tr.t.Fatal(err)
	}
	f.Scope.All = true
	out, n, err := tr.svc.Store.ListConnections(context.Background(), f, 1000, 0)
	if err != nil || n != len(out) {
		tr.t.Fatal(n, len(out), err)
	}
	return out
}

func (tr *tracker) used(c *store.Client) (rx, tx int64) {
	tr.t.Helper()
	day := tr.now.Unix() / 86400
	u, err := tr.svc.Store.ListUsage(context.Background(), store.HistoryFilter{Scope: store.ClientScope{All: true}, ClientID: c.ID}, store.UsageByClient, day-400, day+1)
	if err != nil {
		tr.t.Fatal(err)
	}
	if len(u) == 0 {
		return 0, 0
	}
	return u[0].RxBytes, u[0].TxBytes
}

func TestHistory(t *testing.T) {
	svc := mainService(t)
	c := mkClient(t, svc, "laptop", "")
	tr := newTracker(t, svc)
	start := tr.now

	tr.at(c, "192.0.2.10:1000", 500, 600) // what it moved before counts not
	tr.step(10 * time.Second)
	for i := range 12 {
		tr.at(c, "192.0.2.10:2000", 1000+int64(i)*100, 1000) // another port is no other address
		tr.step(10 * time.Second)
	}
	cs := tr.connections(store.HistoryFilter{})
	if len(cs) != 1 || cs[0].Address != "192.0.2.10" || cs[0].StartedAt != start.Unix() || cs[0].LastSeen != start.Add(2*time.Minute).Unix() ||
		cs[0].RxBytes != 1600 || cs[0].TxBytes != 400 || cs[0].NewNetwork || cs[0].ClientName != "laptop" || cs[0].LocationID != store.MainLocation {
		t.Fatalf("%+v", cs[0])
	}
	if rx, tx := tr.used(c); rx != 1600 || tx != 400 {
		t.Fatal(rx, tx)
	}

	// The interface was made anew: its counters began at 0.
	tr.at(c, "192.0.2.10:2000", 70, 7)
	tr.step(10 * time.Second)
	// A restart goes on where it was, with what was moved meanwhile.
	tr.restart(true)
	tr.at(c, "192.0.2.10:2000", 100, 10)
	tr.step(10 * time.Second)
	if cs := tr.connections(store.HistoryFilter{}); len(cs) != 1 || cs[0].RxBytes != 1700 || cs[0].TxBytes != 410 {
		t.Fatalf("%+v", cs[0])
	}
	if rx, tx := tr.used(c); rx != 1700 || tx != 410 {
		t.Fatal(rx, tx)
	}

	// Away for a moment: the same connection. For longer: another one.
	delete(tr.peers, c.PublicKey)
	tr.step(10 * time.Minute)
	tr.at(c, "192.0.2.10:2000", 100, 10)
	tr.step(20 * time.Minute)
	if cs := tr.connections(store.HistoryFilter{}); len(cs) != 1 {
		t.Fatalf("%d connections after a break", len(cs))
	}
	tr.at(c, "192.0.2.10:2000", 100, 10)
	tr.step(10 * time.Second)
	// From another address in the same network, then from another network.
	tr.at(c, "192.0.2.99:2000", 100, 10)
	tr.step(10 * time.Second)
	tr.at(c, "[2001:db8:1:2::3]:2000", 110, 10)
	tr.step(10 * time.Second)
	got := map[string]*store.Connection{}
	for _, x := range tr.connections(store.HistoryFilter{}) {
		got[fmt.Sprint(x.Address, " ", x.NewNetwork)] = x
	}
	if len(got) != 3 || got["192.0.2.10 false"] == nil || got["192.0.2.99 false"] == nil || got["2001:db8:1:2::3 true"] == nil {
		t.Fatal(got)
	}
	if x := got["2001:db8:1:2::3 true"]; x.RxBytes != 10 || !Live(x, tr.now) || Live(x, tr.now.Add(10*time.Minute)) {
		t.Errorf("%+v", x)
	}
	if cs := tr.connections(store.HistoryFilter{NewOnly: true}); len(cs) != 1 {
		t.Errorf("%d from new networks", len(cs))
	}

	last, began, err := svc.LastConnected(context.Background(), storeAll)
	if err != nil || began != start.Unix() || last[c.ID] < start.Add(30*time.Minute).Unix() {
		t.Error(last, began, err)
	}
}

// What the old owner of a client did is not the new owner's, and whoever
// has a key cannot fill the database by changing addresses.
func TestHistoryOwnersAndFloods(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	var ids []string
	for _, name := range []string{"alice", "bob"} {
		u := &store.User{Username: name, Role: "user", PasswordHash: "x"}
		if err := svc.Store.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, u.ID)
	}
	c, err := svc.CreateClient(ctx, ClientInput{Name: "laptop", Enabled: true, Keepalive: -1, OwnerID: ids[0]}, "")
	if err != nil {
		t.Fatal(err)
	}
	tr := newTracker(t, svc)
	tr.at(c, "192.0.2.10:1", 0, 0)
	tr.step(time.Minute)
	in := InputFromClient(c)
	in.Version, in.OwnerID = store.ClientVersion(c, nil), ids[1]
	if err := svc.UpdateClient(ctx, c, in); err != nil {
		t.Fatal(err)
	}
	tr.at(c, "192.0.2.10:1", 10, 0)
	tr.step(time.Minute) // the owner is read anew at each save
	tr.at(c, "192.0.2.10:1", 20, 0)
	tr.step(time.Minute)
	if n := len(tr.connections(store.HistoryFilter{})); n != 2 {
		t.Fatalf("%d connections", n)
	}
	for i, want := range []int{0, 1} { // alice has no client any more
		f := store.HistoryFilter{Scope: store.ClientScope{OwnerID: ids[i]}}
		cs, n, err := svc.Store.ListConnections(ctx, f, 10, 0)
		if err != nil || n != want || len(cs) != want || (want == 1 && (cs[0].OwnerID != ids[1] || cs[0].NewNetwork)) {
			t.Error(i, n, err)
		}
		u, err := svc.Store.ListUsage(ctx, f, store.UsageByDay, 0, 1<<30)
		if err != nil || len(u) != want {
			t.Error(i, u, err)
		}
	}

	for i := range maxNewConnections + 50 {
		tr.at(c, fmt.Sprintf("[2001:db8::%x]:1", i+1), int64(20+10*i), 0)
		tr.step(time.Second)
	}
	cs := tr.connections(store.HistoryFilter{})
	if len(cs) > maxNewConnections+3 {
		t.Errorf("%d connections", len(cs))
	}
	var rest *store.Connection
	for _, x := range cs {
		if x.Address == "" {
			rest = x
		}
	}
	if rest == nil || rest.RxBytes < 400 || rest.NewNetwork {
		t.Errorf("the rest: %+v", rest)
	}
	if rx, _ := tr.used(c); rx != int64(20+10*(maxNewConnections+49)) {
		t.Error("moved", rx)
	}
}

// When an owner's client was last connected is known longer than its
// connections, and is not known of the time when it was someone else's.
func TestLastConnectedPerOwner(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	alice, bob := &store.User{Username: "alice", Role: "user", PasswordHash: "x"}, &store.User{Username: "bob", Role: "user", PasswordHash: "x"}
	for _, u := range []*store.User{alice, bob} {
		if err := svc.Store.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	c, err := svc.CreateClient(ctx, ClientInput{Name: "laptop", Enabled: true, Keepalive: -1, OwnerID: alice.ID}, "")
	if err != nil {
		t.Fatal(err)
	}
	tr := newTracker(t, svc)
	last := func(u *store.User) int64 {
		t.Helper()
		if err := svc.recordHistory(ctx, tr.now, true); err != nil {
			t.Fatal(err)
		}
		storetest.Exec(t, svc.Store, "DELETE FROM client_connections")
		at, err := svc.Store.LastSeen(ctx, store.ClientScope{OwnerID: u.ID})
		if err != nil {
			t.Fatal(err)
		}
		return at[c.ID]
	}
	tr.at(c, "192.0.2.10:1", 0, 0)
	seen := tr.now.Unix()
	tr.step(time.Minute)
	if got := last(alice); got != seen {
		t.Errorf("alice: %d, want %d", got, seen)
	}
	in := InputFromClient(c)
	in.Version, in.OwnerID = store.ClientVersion(c, nil), bob.ID
	if err := svc.UpdateClient(ctx, c, in); err != nil {
		t.Fatal(err)
	}
	delete(tr.peers, c.PublicKey)
	tr.step(time.Minute)
	if a, b := last(alice), last(bob); a != 0 || b != 0 {
		t.Errorf("after the move: %d %d", a, b)
	}
	if all, err := svc.Store.LastSeen(ctx, storeAll); err != nil || all[c.ID] != seen {
		t.Error(all, err)
	}
	tr.at(c, "192.0.2.10:1", 10, 0)
	tr.step(time.Minute) // moved since the last reading: maybe before
	tr.at(c, "192.0.2.10:1", 20, 0)
	seen = tr.now.Unix()
	tr.step(time.Minute)
	if a, b := last(alice), last(bob); a != 0 || b != seen {
		t.Errorf("used by bob: %d %d, want %d", a, b, seen)
	}
}

// What a client did last before it was given to someone else is not theirs:
// their history begins when it does something as their client.
func TestHistoryOfNewOwner(t *testing.T) {
	ctx := context.Background()
	for _, known := range []bool{true, false} { // whether the history saw it before
		svc := mainService(t)
		alice, bob := &store.User{Username: "alice", Role: "user", PasswordHash: "x"}, &store.User{Username: "bob", Role: "user", PasswordHash: "x"}
		for _, u := range []*store.User{alice, bob} {
			if err := svc.Store.CreateUser(ctx, u); err != nil {
				t.Fatal(err)
			}
		}
		c, err := svc.CreateClient(ctx, ClientInput{Name: "laptop", Enabled: true, Keepalive: -1, OwnerID: alice.ID}, "")
		if err != nil {
			t.Fatal(err)
		}
		tr := newTracker(t, svc)
		tr.now = time.Now().Add(-time.Minute)
		tr.at(c, "192.0.2.10:1", 1000, 1000)
		if known {
			for range 3 {
				tr.step(10 * time.Second)
			}
		}
		in := InputFromClient(c)
		in.Version, in.OwnerID = store.ClientVersion(c, nil), bob.ID
		if err := svc.UpdateClient(ctx, c, in); err != nil {
			t.Fatal(err)
		}
		bobs := func() ([]*store.Connection, []store.Usage, int64) {
			t.Helper()
			if err := svc.recordHistory(ctx, tr.now, true); err != nil {
				t.Fatal(err)
			}
			f := store.HistoryFilter{Scope: store.ClientScope{OwnerID: bob.ID}}
			cs, _, err := svc.Store.ListConnections(ctx, f, 10, 0)
			if err != nil {
				t.Fatal(err)
			}
			us, err := svc.Store.ListUsage(ctx, f, store.UsageByClient, 0, 1<<30)
			if err != nil {
				t.Fatal(err)
			}
			at, err := svc.Store.LastSeen(ctx, f.Scope)
			if err != nil {
				t.Fatal(err)
			}
			return cs, us, at[c.ID]
		}
		for i := range 12 {
			if i == 6 {
				tr.restart(true)
			}
			tr.step(5 * time.Second)
		}
		if cs, us, at := bobs(); len(cs) != 0 || len(us) != 0 || at != 0 {
			t.Errorf("known %t: %d connections, %v, last connected %d", known, len(cs), us, at)
		}
		tr.now = time.Now().Add(time.Minute)
		tr.at(c, "198.51.100.7:1", 1100, 1000)
		tr.step(10 * time.Second)
		tr.at(c, "198.51.100.7:1", 1200, 1000)
		tr.step(10 * time.Second)
		cs, us, at := bobs()
		if len(cs) != 1 || cs[0].Address != "198.51.100.7" || cs[0].StartedAt <= c.HandedAt || cs[0].NewNetwork || at <= c.HandedAt || len(us) != 1 || us[0].RxBytes == 0 {
			t.Errorf("known %t: %+v %v %d, handed over %d", known, cs, us, at, c.HandedAt)
		}
	}
}

// A client that changes hands after the clock was set back is its new owner's
// from then on.
func TestHistoryClockBackAndHandover(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	alice, bob := &store.User{Username: "alice", Role: "user", PasswordHash: "x"}, &store.User{Username: "bob", Role: "user", PasswordHash: "x"}
	for _, u := range []*store.User{alice, bob} {
		if err := svc.Store.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	c, err := svc.CreateClient(ctx, ClientInput{Name: "laptop", Enabled: true, Keepalive: -1, OwnerID: alice.ID}, "")
	if err != nil {
		t.Fatal(err)
	}
	tr := newTracker(t, svc)
	base := tr.now
	tr.now = base.Add(2 * time.Hour)
	tr.at(c, "192.0.2.10:1", 1000, 0)
	tr.step(10 * time.Second)
	tr.now = base
	in := InputFromClient(c)
	in.Version, in.OwnerID = store.ClientVersion(c, nil), bob.ID
	if err := svc.UpdateClient(ctx, c, in); err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		tr.at(c, "198.51.100.7:1", int64(2000+i*1000), 0)
		tr.step(10 * time.Second)
	}
	if err := svc.recordHistory(ctx, tr.now, true); err != nil {
		t.Fatal(err)
	}
	us, err := svc.Store.ListUsage(ctx, store.HistoryFilter{Scope: store.ClientScope{OwnerID: bob.ID}}, store.UsageByClient, 0, 1<<30)
	if err != nil || len(us) != 1 || us[0].RxBytes != 19000 {
		t.Errorf("%+v %v", us, err)
	}
}

// The history can be turned off, which deletes it, and is kept no longer
// than the settings say.
func TestHistorySettings(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	c := mkClient(t, svc, "laptop", "")
	set := func(days int) {
		t.Helper()
		changeSettings(t, svc, func(s *Settings) { s.HistoryDays = days })
	}
	if s, err := svc.Settings(ctx); err != nil || s.HistoryDays != 90 {
		t.Fatal(s.HistoryDays, err)
	}
	tr := newTracker(t, svc)
	for i := range 4 { // 4 connections, 10 days apart
		tr.at(c, "192.0.2.10:1", int64(i*100), 0)
		tr.step(time.Minute)
		tr.connections(store.HistoryFilter{})
		tr.now = tr.now.AddDate(0, 0, 10)
	}
	if n := len(tr.connections(store.HistoryFilter{})); n != 4 {
		t.Fatalf("%d connections", n)
	}
	set(25)
	tr.peers = map[string]wg.PeerStat{}
	if n := len(tr.connections(store.HistoryFilter{})); n != 2 {
		t.Errorf("%d connections of the last 25 days", n)
	}
	// What it moved between two readings counts for the day of the first.
	if rx, _ := tr.used(c); rx != 100 {
		t.Errorf("moved %d", rx)
	}
	set(0)
	if n := len(tr.connections(store.HistoryFilter{})); n != 0 {
		t.Errorf("%d connections after it was turned off", n)
	}
	if last, began, err := svc.LastConnected(ctx, storeAll); err != nil || began != 0 || len(last) != 0 {
		t.Error(last, began, err)
	}
	if UnusedSince(c, storeAll, nil, 0) != 0 {
		t.Error("unused without a history")
	}
	tr.at(c, "192.0.2.10:1", 1000, 0)
	tr.step(time.Minute)
	if n := len(tr.connections(store.HistoryFilter{})); n != 0 {
		t.Error("recorded while off")
	}
	set(30)
	tr.at(c, "192.0.2.10:1", 1000, 0)
	tr.step(time.Minute)
	if n := len(tr.connections(store.HistoryFilter{})); n != 1 {
		t.Error("not recorded when on again")
	}
	if rx, _ := tr.used(c); rx != 0 {
		t.Errorf("what it moved while the history was off counts: %d", rx)
	}

	// The history goes with its client.
	if _, err := svc.DeleteClients(ctx, []*store.Client{c}, func(*store.Client) bool { return true }); err != nil {
		t.Fatal(err)
	}
	a, err := svc.Store.ClientActivity(ctx)
	if err != nil || len(a) != 0 {
		t.Error(a, err)
	}
	for _, days := range []int{-1, store.MaxHistoryDays + 1} {
		s, _ := svc.Settings(ctx)
		s.HistoryDays = days
		if s.Validate() == nil {
			t.Errorf("%d days accepted", days)
		}
	}
}

func TestEndpointAddress(t *testing.T) {
	for in, want := range map[string][2]string{
		"192.0.2.10:51820": {"192.0.2.10", "192.0.2.0/24"}, "[::ffff:192.0.2.10]:1": {"192.0.2.10", "192.0.2.0/24"},
		"[2001:db8:1:2::3]:1": {"2001:db8:1:2::3", "2001:db8:1::/48"}, "[fe80::1%eth0]:1": {"fe80::1", "fe80::/48"},
		"": {"", ""}, "(none)": {"", ""}, "<script>:1": {"", ""},
	} {
		if a, n := endpointAddress(in); a != want[0] || n != want[1] {
			t.Errorf("%s: %s %s", in, a, n)
		}
	}
}

// When the answer to a commit is lost, what was saved is not saved again,
// and the history goes on.
func TestHistoryUnsureSave(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	c := mkClient(t, svc, "laptop", "")
	tr := newTracker(t, svc)
	h := &svc.history
	tr.at(c, "192.0.2.10:1000", 0, 0)
	tr.step(10 * time.Second)
	for i, saved := range []bool{true, false, true} {
		tr.at(c, "192.0.2.10:1000", int64(i)*1000+500, 0)
		tr.step(10 * time.Second)
		if saved {
			// Save it as saveHistory does, and lose the answer.
			before := h.historyState
			before.usage = map[usageKey]*store.Usage{}
			for k, u := range h.usage {
				was := *u
				before.usage[k] = &was
			}
			before.changed, before.open = map[place]bool{}, map[connKey]*openConn{}
			for k := range h.changed {
				before.changed[k] = true
			}
			for k, o := range h.open {
				was := *o
				before.open[k] = &was
			}
			if err := svc.saveHistory(ctx, h, tr.now); err != nil {
				t.Fatal(err)
			}
			before.clients, before.mark = h.clients, h.mark
			h.historyState = before
		} else {
			h.mark++ // it did not get there
		}
		h.unsure = true
		tr.at(c, "192.0.2.10:1000", int64(i)*1000+1000, 0)
		for range 8 {
			tr.step(10 * time.Second)
		}
		if h.unsure {
			t.Error("still unsure")
		}
	}
	if rx, _ := tr.used(c); rx != 3000 {
		t.Error("moved", rx)
	}
	if cs := tr.connections(store.HistoryFilter{}); len(cs) != 1 || cs[0].RxBytes != 3000 {
		t.Errorf("%d connections, %+v", len(cs), cs[0])
	}
}

// How many connections of a day are kept apart does not start anew with the
// service, and one worker does not use up those of the others.
func TestHistoryLimitPerPlace(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	g := mkGroup(t, svc, "g")
	loc := join(t, svc, mkLocation(t, svc, "fra", g.ID), pinOf("ab"))
	c := mkClient(t, svc, "laptop", g.ID)
	tr := newTracker(t, svc)
	for i := range maxNewConnections + 20 {
		p := wg.PeerStat{PublicKey: c.PublicKey, Endpoint: fmt.Sprintf("198.51.100.%d:1", i), LatestHandshake: tr.now}
		if err := svc.LocationReport(ctx, loc, Report{Version: "1.0.0", Implementation: "wireguard", Peers: []wg.PeerStat{p}}); err != nil {
			t.Fatal(err)
		}
		tr.step(time.Second)
		if i == maxNewConnections/2 {
			tr.restart(true)
		}
	}
	tr.at(c, "203.0.113.7:1000", 10, 10)
	tr.step(time.Second)
	n := map[string]int{}
	for _, x := range tr.connections(store.HistoryFilter{}) {
		n[x.LocationID]++
		if x.LocationID == store.MainLocation && x.Address != "203.0.113.7" {
			t.Errorf("main server: address %q", x.Address)
		}
	}
	if n[loc.ID] > maxNewConnections+1 || n[store.MainLocation] != 1 {
		t.Error(n)
	}
}

// handedClient returns a client of alice, and bob, whom tests give it to.
func handedClient(t *testing.T, svc *Service) (alice, bob *store.User, c *store.Client) {
	t.Helper()
	ctx := context.Background()
	alice, bob = &store.User{Username: "alice", Role: "user", PasswordHash: "x"}, &store.User{Username: "bob", Role: "user", PasswordHash: "x"}
	for _, u := range []*store.User{alice, bob} {
		if err := svc.Store.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	c, err := svc.CreateClient(ctx, ClientInput{Name: "laptop", Enabled: true, Keepalive: -1, OwnerID: alice.ID}, "")
	if err != nil {
		t.Fatal(err)
	}
	return alice, bob, c
}

// give makes the user to the owner of c.
func give(t *testing.T, svc *Service, c *store.Client, to string) {
	t.Helper()
	in := InputFromClient(c)
	in.Version, in.OwnerID = store.ClientVersion(c, nil), to
	if err := svc.UpdateClient(context.Background(), c, in); err != nil {
		t.Fatal(err)
	}
}

// The statistics are read less often than the history looks at them: what
// alice's device did until the handover is still in a reading after the first
// one, and is not of bob's.
func TestHistoryReadingsOfLastOwner(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	_, bob, c := handedClient(t, svc)
	t0 := time.Now().Add(-40 * time.Second)
	hs := t0.Add(-20 * time.Second)
	read := func(at time.Time, rx int64) {
		svc.Collector.Ingest([]wg.PeerStat{{PublicKey: c.PublicKey, Endpoint: "192.0.2.10:1", LatestHandshake: hs, RxBytes: rx, TxBytes: 5}}, at)
	}
	tick := func(at time.Time) {
		if err := svc.recordHistory(ctx, at, false); err != nil {
			t.Fatal(err)
		}
	}
	read(t0, 1000)
	tick(t0.Add(time.Second))
	read(t0.Add(30*time.Second), 2000)
	tick(t0.Add(31 * time.Second))
	// Alice's device sends until just before the handover (now), then it is
	// switched off for good.
	give(t, svc, c, bob.ID)
	handed := time.Unix(c.HandedAt, 0)
	tick(handed.Add(time.Second)) // sees the reading from before the handover
	read(handed.Add(2*time.Second), 3000)
	tick(handed.Add(11 * time.Second))
	if err := svc.recordHistory(ctx, handed.Add(12*time.Second), true); err != nil {
		t.Fatal(err)
	}
	// Then bob's device connects.
	hs = handed.Add(20 * time.Second)
	read(handed.Add(30*time.Second), 3500)
	tick(handed.Add(31 * time.Second))
	read(handed.Add(40*time.Second), 4000)
	if err := svc.recordHistory(ctx, handed.Add(41*time.Second), true); err != nil {
		t.Fatal(err)
	}
	cs, _, err := svc.Store.ListConnections(ctx, store.HistoryFilter{Scope: store.ClientScope{OwnerID: bob.ID}}, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 1 || cs[0].StartedAt < hs.Unix() || cs[0].RxBytes > 1000 {
		t.Errorf("bob's connections: %d", len(cs))
		for _, x := range cs {
			t.Errorf("%+v, handed over at %d", x, c.HandedAt)
		}
	}
}

// Two servers with one database: a gives alice's client to bob, and b, whose
// interface bob's device connects to, learns of it.
func TestHistoryHandoverByOtherServer(t *testing.T) {
	ctx := context.Background()
	a := mainService(t)
	b := &Service{Cfg: a.Cfg, Store: a.Store, Box: a.Box, Device: a.Device, Firewall: a.Firewall, Log: a.Log}
	b.Collector = wg.NewCollector(nil, 10*time.Second, time.Hour, a.Log)
	alice, bob, c := handedClient(t, a)
	hs := time.Now()
	see := func(at time.Time, ep string, rx int64, save bool) {
		b.Collector.Ingest([]wg.PeerStat{{PublicKey: c.PublicKey, Endpoint: ep, LatestHandshake: hs, RxBytes: rx, TxBytes: 5}}, at)
		if err := b.recordHistory(ctx, at, save); err != nil {
			t.Fatal(err)
		}
	}
	see(hs, "192.0.2.10:1", 1000, true)
	give(t, a, c, bob.ID)
	at := time.Unix(c.HandedAt, 0)
	hs = at.Add(5 * time.Second)
	see(at.Add(10*time.Second), "198.51.100.7:1", 100, false)
	see(at.Add(20*time.Second), "198.51.100.7:1", 200, false)
	see(at.Add(70*time.Second), "198.51.100.7:1", 300, true)
	cs, _, err := a.Store.ListConnections(ctx, store.HistoryFilter{Scope: store.ClientScope{All: true}}, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	bobs := 0
	for _, x := range cs {
		if x.OwnerID == bob.ID {
			bobs++
		}
		if x.OwnerID == alice.ID && x.Address == "198.51.100.7" {
			t.Errorf("the address of bob's device is in alice's history: %d to %d, handed over at %d", x.StartedAt, x.LastSeen, c.HandedAt)
		}
	}
	if bobs != 1 {
		t.Errorf("%d connections of bob, want 1", bobs)
	}
}

// A new owner who sets another key and then the last one again has no new
// key, also when the worker that knows it did not report since a restart.
func TestKeyIsNotNewAfterRestart(t *testing.T) {
	ctx := context.Background()
	for _, restart := range []bool{false, true} {
		svc := mainService(t)
		alice, bob := &store.User{Username: "alice", Role: "user"}, &store.User{Username: "bob", Role: "user"}
		for _, u := range []*store.User{alice, bob} {
			if err := svc.Store.CreateUser(ctx, u); err != nil {
				t.Fatal(err)
			}
		}
		g := mkGroup(t, svc, "g")
		loc := join(t, svc, mkLocation(t, svc, "fra", g.ID), pinOf("ab"))
		c, err := svc.CreateClient(ctx, ClientInput{Name: "laptop", Enabled: true, Keepalive: -1, GroupID: g.ID, OwnerID: alice.ID}, "")
		if err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-90 * time.Second)
		report := func() {
			if err := svc.LocationReport(ctx, loc, Report{Version: "1.0.0", Implementation: "wireguard",
				Peers: []wg.PeerStat{{PublicKey: c.PublicKey, Endpoint: "192.0.2.10:1", LatestHandshake: old, RxBytes: 5000, TxBytes: 5}}}); err != nil {
				t.Fatal(err)
			}
		}
		svc.Collector.Ingest(nil, time.Now())
		report()
		give(t, svc, c, bob.ID)
		if c.HandedAt == 0 {
			t.Fatal("not handed over")
		}
		if restart { // the worker, which is not reached at the moment, has not reported since
			svc.statsMu.Lock()
			clear(svc.remote)
			clear(svc.locStatus)
			svc.statsMu.Unlock()
		}
		key := c.PublicKey
		kp, _ := wg.GenerateKeyPair()
		for _, k := range []string{kp.Public, key} {
			if err := svc.RotateKeys(ctx, c, k); err != nil {
				t.Fatal(err)
			}
		}
		// The worker comes back. It never had the other key, so its interface
		// still has the peer as it was.
		report()
		st, ok := svc.PeerStat(key)
		if !ok || c.HandedAt == 0 {
			t.Errorf("restart %t: the key counts as new (statistics %t %s)", restart, ok, st.Endpoint)
		}
	}
}

// With a location whose worker never reported, no key counts as new; with one
// that nobody joined, they do.
func TestKeyIsNewWithoutWorkers(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	svc.Collector.Ingest(nil, time.Now())
	loc := mkLocation(t, svc, "fra")
	if svc.keySeen(ctx, "k", "") {
		t.Error("a location without a worker counts")
	}
	loc = join(t, svc, loc, pinOf("ab"))
	if svc.keySeen(ctx, "k", "") {
		t.Error("a worker that serves other clients counts")
	}
	set := func(enabled bool, groups ...string) {
		t.Helper()
		if err := svc.UpdateLocation(ctx, loc, locVersion(t, svc, loc.ID), loc.Name, enabled, mustSettings(t, loc), groups); err != nil {
			t.Fatal(err)
		}
	}
	set(true, "")
	if !svc.keySeen(ctx, "k", "") {
		t.Error("a worker that did not report yet does not count")
	}
	set(false, "")
	if svc.keySeen(ctx, "k", "") {
		t.Error("a location that is turned off counts")
	}
}
