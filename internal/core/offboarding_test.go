package core

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/i18n"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
	assets "github.com/pcmerc/wireguard-simpleui/web"
)

// setDisabled saves the user form of u with only that field changed.
func setDisabled(t *testing.T, svc *Service, u *store.User, off bool) {
	t.Helper()
	ctx := context.Background()
	cur, err := svc.Store.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	shown := store.FormFields(cur, nil)
	want := shown
	want.Disabled = off
	if _, _, _, err := svc.Store.UpdateUserForm(ctx, u.ID, shown, want); err != nil {
		t.Fatal(err)
	}
}

// The clients of a disabled account are cut off everywhere, also when a
// command or another server disabled it, and work again when it is enabled.
func TestDisabledAccountsClients(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	alice, bob, laptop := handedClient(t, svc)
	shared, err := svc.CreateClient(ctx, ClientInput{Name: "printer", Enabled: true, Keepalive: -1, OwnerID: alice.ID, KeepWithoutOwner: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	unowned := mkClient(t, svc, "unowned", "")
	loc := mkLocation(t, svc, "fra", "")
	check := func(when string, want bool) {
		t.Helper()
		if err := svc.applyLocks(ctx, time.Now()); err != nil {
			t.Fatal(when, err)
		}
		snap, err := svc.LocationSnapshot(ctx, loc)
		if err != nil {
			t.Fatal(when, err)
		}
		keys, _, err := svc.servedKeys(ctx, loc)
		if err != nil {
			t.Fatal(when, err)
		}
		for _, c := range []*store.Client{laptop, shared, unowned} {
			want := want || c != laptop
			at := slices.ContainsFunc(snap.Peers, func(p SnapshotPeer) bool { return p.ID == c.ID })
			if connected(t, svc, c) != want || at != want || keys[c.PublicKey] != want {
				t.Errorf("%s: %s is served %t here, %t by the worker, not %t", when, c.Name, connected(t, svc, c), at, want)
			}
		}
	}
	check("at first", true)
	setDisabled(t, svc, alice, true)
	check("disabled", false)
	setDisabled(t, svc, alice, false)
	check("enabled again", true)

	// Another owner makes a cut-off client work at once; without any, it is
	// disabled, as when the account is deleted.
	setDisabled(t, svc, alice, true)
	check("disabled again", false)
	give(t, svc, laptop, bob.ID)
	check("another owner", true)
	give(t, svc, laptop, alice.ID)
	check("back", false)
	give(t, svc, laptop, "")
	check("without an owner", false)
	if c, err := svc.Store.GetClient(ctx, laptop.ID); err != nil || c.Enabled {
		t.Errorf("enabled without an owner: %+v, %v", c, err)
	}
}

// watch records that the history of loc was kept on the last n days before
// now, except the days skip days ago.
func watch(t *testing.T, svc *Service, loc string, now time.Time, n int64, skip ...int64) {
	t.Helper()
	for i := int64(1); i <= n; i++ {
		if !slices.Contains(skip, i) {
			if err := svc.Store.WatchedDay(context.Background(), []string{loc}, now.Unix()/86400-i); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func unusedAfter(t *testing.T, svc *Service, days, warn int) *Settings {
	t.Helper()
	_, s, err := svc.UpdateSettings(context.Background(), func(s *Settings) error {
		s.UnusedDays, s.UnusedWarnDays = days, warn
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return &s
}

// age makes the clients and the history as old as days.
func age(t *testing.T, svc *Service, now time.Time, days int64) {
	t.Helper()
	at := strconv.FormatInt(now.Unix()-days*86400, 10)
	storetest.Exec(t, svc.Store, "UPDATE clients SET created_at = "+at)
	storetest.Exec(t, svc.Store, "UPDATE client_activity SET last_seen = "+at)
}

func TestUnusedClients(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	tr := newTracker(t, svc)
	alice, _, laptop := handedClient(t, svc)
	used, kept, off, orphan := mkClient(t, svc, "used", ""), mkClient(t, svc, "kept", ""), mkClient(t, svc, "off", ""), mkClient(t, svc, "orphan", "")
	in := InputFromClient(kept)
	in.Version, in.KeepUnused = store.ClientVersion(kept, nil), true
	if err := svc.UpdateClient(ctx, kept, in); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetClientsEnabled(ctx, []*store.Client{off}, false, nil); err != nil {
		t.Fatal(err)
	}
	tr.at(used, "192.0.2.1:1000", 0, 0)
	tr.restart(true)
	now := tr.now
	s := unusedAfter(t, svc, 30, 7)
	if s.UnusedFrom == 0 {
		t.Fatal("not known since when")
	}
	s.UnusedFrom = now.Unix() // the tracker's time can be in another day
	age(t, svc, now, 100)
	state := func(c *store.Client) Unused {
		t.Helper()
		all, err := svc.UnusedClients(ctx, s, now)
		if err != nil {
			t.Fatal(err)
		}
		u, ok := all[c.ID]
		if !ok {
			return Unused{Left: -1}
		}
		return u
	}

	// Unwatched days do not count.
	if u := state(laptop); u.Days != 0 || u.Left != 30 {
		t.Fatalf("%+v", u)
	}
	watch(t, svc, store.MainLocation, now, 40, 3, 4)
	if u := state(laptop); u.Days != 38 || u.Left != 7 {
		t.Errorf("not warned for 7 days: %+v", u)
	}
	noted := func(days int64) {
		storetest.Exec(t, svc.Store, "UPDATE clients SET idle_noted = "+strconv.FormatInt(now.Unix()-days*86400, 10))
	}
	noted(20)
	if u := state(laptop); u.Left != 7 { // before the setting was made
		t.Errorf("%+v", u)
	}
	s.UnusedFrom = now.Unix() - 5*86400
	if u := state(laptop); u.Left != 4 { // three of the five days since count
		t.Errorf("%+v", u)
	}
	s.UnusedFrom = 0
	if u := state(laptop); u.Left != 0 {
		t.Errorf("%+v", u)
	}
	for _, c := range []*store.Client{kept, off} {
		if u := state(c); u.Left != -1 {
			t.Errorf("%s: %+v", c.Name, u)
		}
	}

	// Its owner was away: from when the account is enabled again.
	setDisabled(t, svc, alice, true)
	if u := state(laptop); u.Left != -1 {
		t.Errorf("cut off: %+v", u)
	}
	setDisabled(t, svc, alice, false)
	if u := state(laptop); u.Days != 0 || u.Left != 30 {
		t.Errorf("enabled again: %+v", u)
	}

	// A worker it may use has to be watched too.
	loc := join(t, svc, mkLocation(t, svc, "fra", ""), strings.Repeat("a", 64))
	if u := state(orphan); u.Days != 0 || u.Left != 30 {
		t.Errorf("with a worker nobody watched: %+v", u)
	}
	watch(t, svc, loc.ID, now, 29)
	if u := state(orphan); u.Days != 27 || u.Left != 3 {
		t.Errorf("with a worker watched for a while: %+v", u)
	}
	watch(t, svc, loc.ID, now, 40)

	// When it is not known yet, it still has the days of the warning.
	noted(0)
	storetest.Exec(t, svc.Store, "UPDATE clients SET idle_noted = 0 WHERE name = 'orphan'")
	if u := state(orphan); u.Left != 7 {
		t.Errorf("at once: %+v", u)
	}
	svc.disableUnused(ctx, now)
	if c, err := svc.Store.GetClient(ctx, orphan.ID); err != nil || !c.Enabled || c.IdleNoted != now.Unix() {
		t.Fatalf("%+v %v", c, err)
	}
	if c, err := svc.Store.GetClient(ctx, kept.ID); err != nil || c.IdleNoted != 0 {
		t.Fatalf("one that is kept: %+v %v", c, err)
	}
	noted(20)

	// Used today, as the history says.
	tr.at(used, "192.0.2.1:1000", 10, 10)
	if _, _, err := svc.UpdateSettings(ctx, func(s *Settings) error { s.UnusedFrom = 0; return nil }); err != nil {
		t.Fatal(err)
	}
	svc.Collector.Ingest([]wg.PeerStat{tr.peers[used.PublicKey]}, now)
	svc.disableUnused(ctx, now)
	for c, want := range map[*store.Client]bool{laptop: true, used: true, kept: true, off: false, orphan: false} {
		if got, err := svc.Store.GetClient(ctx, c.ID); err != nil || got.Enabled != want {
			t.Errorf("%s: enabled %t, not %t (%v)", c.Name, got.Enabled, want, err)
		}
	}
	if connected(t, svc, orphan) || !connected(t, svc, laptop) {
		t.Error("not applied")
	}
	log, _, err := svc.Store.ListAudit(ctx, store.AuditFilter{}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, a := range log {
		if a.Action == "client.unused" {
			n++
			if a.Target != "orphan" || !strings.Contains(a.Details, "not connected since ") {
				t.Errorf("%+v", a)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d entries", n)
	}

	// Enabled again it has as long as before.
	if _, err := svc.SetClientsEnabled(ctx, []*store.Client{orphan}, true, nil); err != nil {
		t.Fatal(err)
	}
	if u := state(orphan); u.Days != 0 || u.Left != 30 {
		t.Errorf("enabled again: %+v", u)
	}
}

// Its owner is told once, in time.
func TestUnusedWarning(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	bundle, err := i18n.Load(assets.FS, "locales")
	if err != nil {
		t.Fatal(err)
	}
	rec := &mail.Recorder{}
	svc.I18n, svc.Cfg.BaseURL = bundle, "https://vpn.example.test"
	svc.Mailer = mail.NewMailer(svc.MailConfig, rec, slog.New(slog.DiscardHandler))
	mctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	go svc.Mailer.Run(mctx)
	if _, _, err := svc.UpdateSettings(ctx, func(st *Settings) error {
		return svc.SetSMTP(st, SMTPSettings{Host: "localhost", Security: mail.SecurityNone, From: "vpn@example.test"}, "", false)
	}); err != nil {
		t.Fatal(err)
	}
	_, _, laptop := handedClient(t, svc)
	storetest.Exec(t, svc.Store, "UPDATE app_users SET email = 'alice@example.test', email_verified = TRUE WHERE username = 'alice'")
	tr := newTracker(t, svc)
	tr.restart(true)
	unusedAfter(t, svc, 30, 7)
	if _, _, err := svc.UpdateSettings(ctx, func(s *Settings) error { s.UnusedFrom = 0; return nil }); err != nil {
		t.Fatal(err)
	}
	age(t, svc, tr.now, 100)
	watch(t, svc, store.MainLocation, tr.now, 22)
	svc.disableUnused(ctx, tr.now) // 8 days left
	waitMessages(t, rec, 0)
	watch(t, svc, store.MainLocation, tr.now, 50) // all at once
	svc.disableUnused(ctx, tr.now)
	svc.disableUnused(ctx, tr.now.Add(time.Hour))
	m := waitMessages(t, rec, 1)[0]
	if m.To != "alice@example.test" || !strings.Contains(m.Subject, "laptop") || !strings.Contains(m.Body, ": 7") {
		t.Errorf("%+v", m)
	}
	enabled := func(when string, want bool) {
		t.Helper()
		if c, err := svc.Store.GetClient(ctx, laptop.ID); err != nil || c.Enabled != want {
			t.Errorf("%s: enabled %t (%v)", when, c.Enabled, err)
		}
	}
	enabled("with 7 days left", true)
	exempt := func(on bool) {
		t.Helper()
		c, err := svc.Store.GetClient(ctx, laptop.ID)
		if err != nil {
			t.Fatal(err)
		}
		in := InputFromClient(c)
		in.Version, in.KeepUnused = store.ClientVersion(c, nil), on
		if err := svc.UpdateClient(ctx, c, in); err != nil {
			t.Fatal(err)
		}
	}
	later := func(days int) time.Time { return tr.now.AddDate(0, 0, days) }
	watch(t, svc, store.MainLocation, later(40), 40)
	svc.disableUnused(ctx, later(6))
	enabled("with a day left", true)

	// An exemption that ends does not end it at once: it is told again.
	exempt(true)
	svc.disableUnused(ctx, later(20))
	exempt(false)
	svc.disableUnused(ctx, later(21))
	enabled("no longer exempt", true)
	if m := waitMessages(t, rec, 2)[1]; !strings.Contains(m.Body, ": 7") {
		t.Errorf("%+v", m)
	}
	svc.disableUnused(ctx, later(27))
	enabled("six days later", true)
	svc.disableUnused(ctx, later(28))
	enabled("seven days later", false)
	waitMessages(t, rec, 2)
}

// A day counts only when it is known who was connected, and one that came and
// went while the service did not look was used all the same.
func TestWatches(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	tr := newTracker(t, svc)
	c := mkClient(t, svc, "laptop", "")
	loc := join(t, svc, mkLocation(t, svc, "fra", ""), strings.Repeat("a", 64))
	peer := wg.PeerStat{PublicKey: c.PublicKey, LatestHandshake: time.Now()}
	for _, x := range []struct {
		what string
		r    Report
		want bool
	}{
		{"its clients", Report{Peers: []wg.PeerStat{peer}}, true},
		{"none", Report{}, false},
		{"an error", Report{Peers: []wg.PeerStat{peer}, Error: "nft: not permitted"}, false},
		{"its clients again", Report{Peers: []wg.PeerStat{peer}}, true},
	} {
		x.r.Version, x.r.Implementation = "1.0.0", "wireguard"
		if err := svc.LocationReport(ctx, loc, x.r); err != nil {
			t.Fatal(err)
		}
		if got := svc.watches(loc.ID, time.Now()); got != x.want {
			t.Errorf("%s: %t", x.what, got)
		}
	}
	if svc.watches("other", time.Now()) {
		t.Error("one nobody heard of")
	}
	svc.Collector.Ingest(nil, tr.now)
	if !svc.watches(store.MainLocation, tr.now) || svc.watches(store.MainLocation, tr.now.Add(time.Hour)) {
		t.Error("the main server")
	}
	svc.statusMu.Lock()
	svc.wgErr = errors.New("failed")
	svc.statusMu.Unlock()
	if svc.watches(store.MainLocation, tr.now) {
		t.Error("a main server whose configuration could not be applied")
	}

	// Seen ten minutes after its last handshake.
	tr.at(c, "192.0.2.1:1000", 10, 10)
	at := tr.now
	tr.now = tr.now.Add(10 * time.Minute)
	tr.step(0)
	tr.restart(true)
	last, _, err := svc.LastConnected(ctx, storeAll)
	if err != nil || last[c.ID] != at.Unix() {
		t.Errorf("last connected %d, not %d (%v)", last[c.ID], at.Unix(), err)
	}
	if n := len(tr.connections(store.HistoryFilter{})); n != 0 {
		t.Errorf("%d connections", n)
	}
}

// Deleting an account disconnects its clients, whichever server does it.
func TestDeletedAccountsClients(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	alice, _, laptop := handedClient(t, svc)
	other := mkClient(t, svc, "other", "")
	if !connected(t, svc, laptop) {
		t.Fatal("not connected")
	}
	if _, err := svc.Store.DeleteUser(ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.applyLocks(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if connected(t, svc, laptop) || !connected(t, svc, other) {
		t.Error("not disconnected")
	}
	// Nothing changed since.
	at, _ := svc.Status()
	if err := svc.applyLocks(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if now, _ := svc.Status(); now != at {
		t.Error("applied again for nothing")
	}
}

func TestUnusedSettings(t *testing.T) {
	svc := mainService(t)
	ctx := context.Background()
	for _, x := range []struct {
		unused, warn, history int
		ok                    bool
	}{{0, 7, 90, true}, {0, 7, 0, true}, {7, 0, 1, true}, {7, 6, 90, true}, {7, 7, 90, false}, {30, 60, 90, false}, {365, 90, 90, true}, {6, 7, 90, false}, {366, 7, 90, false}, {-1, 7, 90, false}, {30, 7, 0, false}, {365, 91, 90, false}, {30, -1, 90, false}} {
		_, _, err := svc.UpdateSettings(ctx, func(s *Settings) error {
			s.UnusedDays, s.UnusedWarnDays, s.HistoryDays = x.unused, x.warn, x.history
			return nil
		})
		if (err == nil) != x.ok {
			t.Errorf("%+v: %v", x, err)
		}
	}
	// It counts anew from when it is turned on or shortened.
	for _, x := range []struct {
		days int
		anew bool
	}{{60, true}, {90, false}, {30, true}, {30, false}, {0, false}, {30, true}} {
		_, s, err := svc.UpdateSettings(ctx, func(s *Settings) error {
			if x.anew && s.UnusedDays > 0 && s.UnusedDays <= x.days {
				s.UnusedDays = 0 // the row before
			}
			s.HistoryDays, s.UnusedDays, s.UnusedWarnDays, s.UnusedFrom = 90, x.days, 7, 1
			return nil
		})
		if err != nil || (s.UnusedFrom != 1) != x.anew {
			t.Errorf("%+v: %d %v", x, s.UnusedFrom, err)
		}
	}
	for _, x := range []struct {
		nets string
		ok   bool
	}{{"10.8.0.0/24", true}, {"203.0.113.7", true}, {"fd42::1/64", true}, {"nonsense", false}, {"fe80::1%eth0", false}} {
		_, s, err := svc.UpdateSettings(ctx, func(s *Settings) error { s.AdminNetworks = []string{x.nets}; return nil })
		if (err == nil) != x.ok {
			t.Errorf("%s: %v", x.nets, err)
		}
		if x.nets == "fd42::1/64" && s.AdminNetworks[0] != "fd42::/64" {
			t.Error(s.AdminNetworks)
		}
	}
}

// A server that runs without distributed mode does not hear the workers, so
// it does not know whether their clients are used.
func TestUnusedAtWorkersNotHeard(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	staff := mkGroup(t, svc, "staff")
	fra := join(t, svc, mkLocation(t, svc, "fra", staff.ID), strings.Repeat("a", 64))
	at, both, here := mkClient(t, svc, "at fra", staff.ID), mkClient(t, svc, "at both", staff.ID), mkClient(t, svc, "here", "")
	if err := svc.SetClientLocations(ctx, at, []string{fra.ID}); err != nil {
		t.Fatal(err)
	}
	tr := newTracker(t, svc)
	tr.restart(true)
	unusedAfter(t, svc, 30, 7)
	if _, _, err := svc.UpdateSettings(ctx, func(s *Settings) error { s.UnusedFrom = 0; return nil }); err != nil {
		t.Fatal(err)
	}
	age(t, svc, tr.now, 100)
	watch(t, svc, store.MainLocation, tr.now, 60)
	for _, mode := range []string{"main", ""} {
		svc.Cfg.Cluster.Mode = mode
		s, err := svc.Settings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		u, err := svc.UnusedClients(ctx, &s, tr.now)
		if err != nil || u[at.ID].Days != 0 || u[both.ID].Days != 0 || u[here.ID].Days < 30 {
			t.Errorf("mode %q: %+v, %+v, %+v, %v", mode, u[at.ID], u[both.ID], u[here.ID], err)
		}
	}
}

// A client is not saved for an account that is gone, and one that an earlier
// version left enabled is disabled at the start.
func TestClientsOfAccountsThatAreGone(t *testing.T) {
	ctx := t.Context()
	svc := mainService(t)
	u := &store.User{Username: "leaver", Role: rbac.RoleUser, ClientQuota: -1}
	if err := svc.Store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	c := mkClient(t, svc, "laptop", "")
	in := InputFromClient(c)
	in.OwnerID, in.Version = u.ID, store.ClientVersion(c, nil)
	if err := svc.UpdateClient(ctx, c, in); err != nil {
		t.Fatal(err)
	}
	storetest.Exec(t, svc.Store, "DELETE FROM app_users WHERE id = '"+u.ID+"'")
	_, err := svc.CreateClient(ctx, ClientInput{Name: "phone", Enabled: true, Keepalive: -1, OwnerID: u.ID}, "")
	if ve := new(ValidationError); !errors.As(err, &ve) || !slices.Equal(ve.Errs, []string{"owner does not exist"}) {
		t.Errorf("a new client: %v", err)
	}
	for range 2 {
		if err := svc.Init(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := svc.Store.GetClient(ctx, c.ID); err != nil || got.Enabled || got.OwnerID != "" {
		t.Errorf("after the start: %+v %v", got, err)
	}
	list, _, err := svc.Store.ListAudit(ctx, store.AuditFilter{Query: "client.disabled"}, 5, 0)
	if err != nil || len(list) != 1 || list[0].Target != "laptop" {
		t.Errorf("audit log: %d entries %v", len(list), err)
	}
}
