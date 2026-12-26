package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/i18n"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
	assets "github.com/pcmerc/wireguard-simpleui/web"
)

func dataLimit(bytes int64, action string, slow int) store.Bandwidth {
	return store.Bandwidth{Bytes: bytes, Period: store.PeriodMonth, Action: action, Slow: slow}
}

// limitClient gives the client c a limit of its own.
func limitClient(t *testing.T, svc *Service, c *store.Client, b store.Bandwidth) {
	t.Helper()
	cur, err := svc.Store.GetClient(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	in := InputFromClient(cur)
	in.Version, in.Bandwidth = store.ClientVersion(cur, nil), store.OwnBandwidth{Set: true, Bandwidth: b}
	if err := svc.UpdateClient(context.Background(), cur, in); err != nil {
		t.Fatal(err)
	}
}

// limitGroup sets the limits of a group; "" is the clients and users
// without one.
func limitGroup(t *testing.T, svc *Service, group string, clients, members store.Bandwidth) {
	t.Helper()
	ctx := context.Background()
	was, err := svc.Store.GroupAccess(ctx, group)
	if err != nil {
		t.Fatal(err)
	}
	want := was
	want.ClientBandwidth, want.MemberBandwidth = clients, members
	if _, _, err := svc.Store.UpdateGroupAccess(ctx, group, was, want); err != nil {
		t.Fatal(err)
	}
}

var moveMark int64

// move records that c, or its owner's client, moved n bytes today, and looks
// what follows, as is done about once a minute.
func move(t *testing.T, svc *Service, c *store.Client, n int64) {
	t.Helper()
	ctx := context.Background()
	moveMark++
	if err := svc.Store.SaveHistory(ctx, &store.HistoryBatch{Mark: 1<<40 + moveMark, Usage: []store.Usage{{ClientID: c.ID, OwnerID: c.OwnerID, LocationID: store.MainLocation, Day: time.Now().Unix() / 86400, RxBytes: n / 2, TxBytes: n - n/2}}}); err != nil {
		t.Fatal(err)
	}
	if err := svc.watchBandwidth(ctx); err != nil {
		t.Fatal(err)
	}
}

// speedsOf lists the speeds that hold for c in the snapshot of loc.
func speedsOf(t *testing.T, svc *Service, loc *store.Location, c *store.Client) string {
	t.Helper()
	snap, err := svc.LocationSnapshot(context.Background(), loc)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range snap.Peers {
		if p.ID != c.ID {
			continue
		}
		var out []string
		for _, i := range p.Limits {
			l := snap.Limits[i]
			out = append(out, fmt.Sprintf("shared=%t %d/%d", l.Shared, l.Up, l.Down))
		}
		return strings.Join(out, ", ")
	}
	return "cut off"
}

func auditOf(t *testing.T, svc *Service, action string) []string {
	t.Helper()
	log, _, err := svc.Store.ListAudit(context.Background(), store.AuditFilter{}, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range log {
		if a.Action == action {
			out = append(out, a.Target+": "+a.Details)
		}
	}
	return out
}

func TestDataUsedUp(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	loc := mkLocation(t, svc, "fra", "")
	alice, _, laptop := handedClient(t, svc)
	phone, err := svc.CreateClient(ctx, ClientInput{Name: "phone", Enabled: true, Keepalive: -1, OwnerID: alice.ID}, "")
	if err != nil {
		t.Fatal(err)
	}
	other := mkClient(t, svc, "other", "")
	check := func(when string, wants ...string) {
		t.Helper()
		for i, c := range []*store.Client{laptop, phone, other} {
			got := speedsOf(t, svc, loc, c)
			if got != wants[i] {
				t.Errorf("%s: %s is limited to %q, not %q", when, c.Name, got, wants[i])
			}
			keys, _, err := svc.servedKeys(ctx, loc)
			if err != nil {
				t.Fatal(err)
			}
			if on := wants[i] != "cut off"; connected(t, svc, c) != on || keys[c.PublicKey] != on {
				t.Errorf("%s: %s is not served as it should be", when, c.Name)
			}
		}
	}
	limitGroup(t, svc, "", store.Bandwidth{Down: 9000}, store.Bandwidth{Bytes: 1000, Period: store.PeriodMonth, Action: store.ActionCut, Up: 5000})
	limitClient(t, svc, laptop, dataLimit(300, store.ActionSlow, 256))
	limitClient(t, svc, other, dataLimit(100, store.ActionWarn, 0))
	if err := svc.applyLocks(ctx, time.Now()); err != nil { // as set by another server
		t.Fatal(err)
	}
	check("at first", "shared=true 5000/0", "shared=false 0/9000, shared=true 5000/0", "")
	move(t, svc, laptop, 299)
	check("nearly", "shared=true 5000/0", "shared=false 0/9000, shared=true 5000/0", "")
	move(t, svc, laptop, 1)
	check("the client's data is used up", "shared=false 256/256, shared=true 5000/0", "shared=false 0/9000, shared=true 5000/0", "")
	move(t, svc, phone, 700)
	check("the user's data is used up", "cut off", "cut off", "")
	move(t, svc, other, 700)
	check("only told", "cut off", "cut off", "")
	for action, want := range map[string]string{
		"client.data_used": "other: the data for this month is used up (100 bytes): not limited until |laptop: the data for this month is used up (300 bytes): slowed down to 256 kbit/s until ",
		"user.data_used":   "alice: the data for this month is used up (1000 bytes): disconnected until ",
	} {
		got := auditOf(t, svc, action)
		for i, w := range strings.Split(want, "|") {
			if len(got) != strings.Count(want, "|")+1 || !strings.HasPrefix(got[i], w) {
				t.Errorf("%s: %q", action, got)
			}
		}
	}
	snap := svc.applied
	if want := store.PeriodEnd(store.PeriodMonth, time.Now().Unix()/86400); snap.unlocked.next != want {
		t.Errorf("made anew at %d, not when the month ends at %d", snap.unlocked.next, want)
	}

	// More data, or none counted, connects them at once.
	limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(2000, store.ActionCut, 0))
	if err := svc.applyLocks(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	check("more for the user", "shared=false 256/256", "", "")
	limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(1000, store.ActionCut, 0))
	if err := svc.applyLocks(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	check("less again", "cut off", "cut off", "")
	if was, err := svc.ResetBandwidth(ctx, store.UserSubject(alice.ID)); err != nil || was.Month != 1000 {
		t.Error(was, err)
	}
	check("the user's count begins anew", "shared=false 256/256", "", "")

	// The next period.
	move(t, svc, phone, 1000)
	check("used up again", "cut off", "cut off", "")
	storetest.Exec(t, svc.Store, "UPDATE bandwidth_usage SET day_start = day_start - 40, week_start = week_start - 40, month_start = month_start - 40")
	if err := svc.applyLocks(ctx, time.Unix(svc.applied.unlocked.next-1, 0)); err != nil {
		t.Fatal(err)
	}
	if connected(t, svc, phone) {
		t.Error("connected before the period ends")
	}
	if err := svc.applyLocks(ctx, time.Unix(svc.applied.unlocked.next, 0)); err != nil {
		t.Fatal(err)
	}
	check("the next period", "", "", "")
}

// An older worker does not get what it cannot say it has.
func TestSnapshotWithoutLimits(t *testing.T) {
	svc := mainService(t)
	loc := mkLocation(t, svc, "fra", "")
	c := mkClient(t, svc, "a", "")
	mkClient(t, svc, "b", "")
	plain, err := svc.LocationSnapshot(context.Background(), loc)
	if err != nil {
		t.Fatal(err)
	}
	if plain.WithoutLimits() != plain {
		t.Error("copied for nothing")
	}
	limitClient(t, svc, c, store.Bandwidth{Up: 100})
	snap, err := svc.LocationSnapshot(context.Background(), loc)
	if err != nil {
		t.Fatal(err)
	}
	without := snap.WithoutLimits()
	if len(snap.Limits) != 1 || without.Hash() != plain.Hash() || snap.Hash() == plain.Hash() {
		t.Error("not the snapshot without the limits")
	}
	if b, _ := json.Marshal(without); strings.Contains(string(b), "limits") {
		t.Errorf("%s", b)
	}
	if i := slices.IndexFunc(snap.Peers, func(p SnapshotPeer) bool { return p.ID == c.ID }); len(snap.Peers[i].Limits) != 1 {
		t.Error("the snapshot itself lost its limits")
	}
}

// A worker takes only limits it understands, and speeds are by address.
func TestPlanLimits(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	peer := func(id, ip string, limits ...int) SnapshotPeer {
		kp, _ := wg.GenerateKeyPair()
		return SnapshotPeer{ID: id, PublicKey: kp.Public, AllowedIPs: strings.Fields(ip), Limits: limits}
	}
	p, err := PlanFromSnapshot(&Snapshot{Location: "main", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"}, FirewallBackend: "nftables",
		Peers:  []SnapshotPeer{peer("a", "10.8.0.2/32 192.0.2.0/24 192.0.2.9/32", 0, 1), peer("b", "10.8.0.3/32", 1, 2, 7, -1), peer("c", "10.8.0.4/32")},
		Limits: []SnapshotLimit{{ID: "a", Up: 100}, {ID: "e", Shared: true, Down: 200}, {ID: "b", Up: 1}, {ID: "none", Up: 100}}}, "mock", time.Now(), log)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Device.Peers) != 3 || len(p.Limits) != 2 {
		t.Fatalf("%+v", p.Limits)
	}
	nets := func(s ...string) (out []netip.Prefix) {
		for _, x := range s {
			out = append(out, netip.MustParsePrefix(x))
		}
		return out
	}
	if l := p.Limits[0]; l.ID != "a" || !slices.Equal(l.Members, nets("10.8.0.2/32", "192.0.2.0/24")) {
		t.Errorf("%+v", l)
	}
	if l := p.Limits[1]; !l.Shared || l.Down != 200 || !slices.Equal(l.Members, nets("10.8.0.2/32", "10.8.0.3/32", "192.0.2.0/24")) {
		t.Errorf("%+v", l)
	}
}

func TestDataNotCounted(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	c := mkClient(t, svc, "a", "")
	keep := func(days int) error {
		_, _, err := svc.UpdateSettings(ctx, func(s *Settings) error { s.HistoryDays = days; return nil })
		return err
	}
	invalid := func(what, code string, err error) {
		t.Helper()
		var v *ValidationError
		if !errors.As(err, &v) || !strings.Contains(fmt.Sprintf("%+v", *v), code) {
			t.Errorf("%s: %v", what, err)
		}
	}
	limitClient(t, svc, c, dataLimit(100, store.ActionCut, 0))
	invalid("no history while data is limited", "bandwidth", keep(0))
	limitClient(t, svc, c, store.Bandwidth{Up: 100})
	if err := keep(0); err != nil {
		t.Fatal(err)
	}
	b := store.OwnBandwidth{Set: true, Bandwidth: dataLimit(100, store.ActionCut, 0)}
	invalid("a user", "bandwidth.err_history", svc.CheckUserBandwidth(ctx, b))
	if err := svc.CheckUserBandwidth(ctx, store.OwnBandwidth{Set: true, Bandwidth: store.Bandwidth{Up: 100}}); err != nil {
		t.Error(err)
	}
	cur, err := svc.Store.GetClient(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	in := InputFromClient(cur)
	in.Version, in.Bandwidth = store.ClientVersion(cur, nil), b
	invalid("a client", "bandwidth.err_history", svc.UpdateClient(ctx, cur, in))
	_, err = svc.CreateClient(ctx, ClientInput{Name: "b", Enabled: true, Keepalive: -1, Bandwidth: b}, "")
	invalid("a new client", "bandwidth.err_history", err)
	g := mkGroup(t, svc, "g")
	access := store.GroupAccess{MemberBandwidth: b.Bandwidth}
	_, err = svc.UpdateGroup(ctx, g.ID, store.GroupFormFields(g, nil, &store.GroupAccess{}), store.GroupFormFields(g, nil, &access))
	invalid("a group", "bandwidth.err_history", err)
	b.Up = 1
	invalid("too slow", "bandwidth.err_invalid", svc.CheckUserBandwidth(ctx, b))
}

func TestBandwidthMails(t *testing.T) {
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
	storetest.Exec(t, svc.Store, `UPDATE app_users SET email = 'alice@example.test', email_verified = TRUE WHERE username = 'alice'`)
	limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(1<<30, store.ActionSlow, 512))
	is := func(m mail.Message, to string, parts ...string) {
		t.Helper()
		if m.To != to {
			t.Errorf("to %s", m.To)
		}
		for _, p := range parts {
			if !strings.Contains(m.Subject+"\n"+m.Body, p) {
				t.Errorf("%q is not in %s\n%s", p, m.Subject, m.Body)
			}
		}
	}
	move(t, svc, laptop, 1<<30*79/100)
	waitMessages(t, rec, 0)
	move(t, svc, laptop, 1<<30/100+10)
	move(t, svc, laptop, 1)
	is(waitMessages(t, rec, 1)[0], "alice@example.test", "alice", "819.2 MiB", "1.0 GiB", "512 kbit/s")
	move(t, svc, laptop, 1<<30)
	move(t, svc, laptop, 1)
	is(waitMessages(t, rec, 2)[1], "alice@example.test", "1.8 GiB", "512 kbit/s")
	// Whoever was told that most of it is used is not told so again when that
	// is to be later.
	limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(2<<30, store.ActionSlow, 512))
	move(t, svc, laptop, 1)
	waitMessages(t, rec, 2)
	changeSettings(t, svc, func(s *Settings) { s.BandwidthWarnPercent = 90 })
	move(t, svc, laptop, 1)
	waitMessages(t, rec, 2)
	// More data is told again when that is used up.
	limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(4<<30, store.ActionCut, 0))
	move(t, svc, laptop, 1)
	waitMessages(t, rec, 2)
	move(t, svc, laptop, 3<<30)
	is(waitMessages(t, rec, 3)[2], "alice@example.test", "4.0 GiB")

	// Not warned in advance.
	if _, _, err := svc.UpdateSettings(ctx, func(s *Settings) error { s.BandwidthWarnPercent = 0; return nil }); err != nil {
		t.Fatal(err)
	}
	limitGroup(t, svc, "", store.Bandwidth{}, store.Bandwidth{})
	limitClient(t, svc, laptop, dataLimit(100<<30, store.ActionWarn, 0))
	move(t, svc, laptop, 93<<30)
	waitMessages(t, rec, 3)
	move(t, svc, laptop, 93<<30)
	is(waitMessages(t, rec, 4)[3], "alice@example.test", "laptop", "100.0 GiB")
}

// movedBy returns what a client or a user moved this month.
func movedBy(t *testing.T, svc *Service, subject string) int64 {
	t.Helper()
	_, as, err := svc.clientAssignments(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	return as.access.Bandwidth.Moved[subject].Month
}

// The count of a client goes on with another owner, or whoever gives clients
// away could begin it anew. That of its owners is of their time only.
func TestDataAtHandover(t *testing.T) {
	svc := mainService(t)
	alice, bob, c := handedClient(t, svc)
	limitClient(t, svc, c, dataLimit(1000, store.ActionCut, 0))
	tr := newTracker(t, svc)
	tr.at(c, "192.0.2.10:1", 0, 0)
	tr.step(10 * time.Second)
	tr.at(c, "192.0.2.10:1", 600, 0)
	tr.step(10 * time.Second)
	for _, to := range []string{"", bob.ID} {
		cur, err := svc.Store.GetClient(context.Background(), c.ID)
		if err != nil {
			t.Fatal(err)
		}
		give(t, svc, cur, to)
	}
	tr.connections(store.HistoryFilter{})
	if a, b, n := movedBy(t, svc, store.UserSubject(alice.ID)), movedBy(t, svc, store.UserSubject(bob.ID)), movedBy(t, svc, store.ClientSubject(c.ID)); a != 600 || b != 0 || n != 600 {
		t.Errorf("alice %d, bob %d, the client %d", a, b, n)
	}
	tr.at(c, "192.0.2.10:1", 1100, 0)
	tr.step(10 * time.Second)
	tr.connections(store.HistoryFilter{})
	if err := svc.watchBandwidth(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := movedBy(t, svc, store.ClientSubject(c.ID)); n != 1100 || connected(t, svc, c) {
		t.Errorf("moved %d, connected %t", n, connected(t, svc, c))
	}
}

// Two servers with one database have an interface each, with its own
// counters, and a worker can report to either. Nothing is counted twice.
func TestDataOfTwoServers(t *testing.T) {
	ctx := context.Background()
	a := mainService(t)
	loc := join(t, a, mkLocation(t, a, "fra", ""), strings.Repeat("a", 64))
	b := &Service{Cfg: a.Cfg, Store: a.Store, Box: a.Box, Device: a.Device, Firewall: a.Firewall, Log: a.Log}
	b.Collector = wg.NewCollector(nil, 10*time.Second, time.Hour, a.Log)
	a.history.host, b.history.host = "a", "b"
	c := mkClient(t, a, "laptop", "")
	limitClient(t, a, c, dataLimit(1<<30, store.ActionCut, 0)) // so that it is counted
	now := noonAhead()
	record := func(svc *Service) {
		t.Helper()
		if err := svc.recordHistory(ctx, now, true); err != nil {
			t.Fatal(err)
		}
	}
	// see lets a server look at its own counters, and at those of the worker
	// if that reports to it.
	see := func(svc *Service, rx, worker int64) {
		t.Helper()
		now = now.Add(10 * time.Second)
		svc.Collector.Ingest([]wg.PeerStat{{PublicKey: c.PublicKey, Endpoint: "192.0.2.10:1", LatestHandshake: now, RxBytes: rx}}, now)
		if worker >= 0 {
			if err := svc.LocationReport(ctx, loc, Report{Version: "1.0.0", Implementation: "wireguard"}); err != nil {
				t.Fatal(err)
			}
			svc.collectors()[loc.ID].Ingest([]wg.PeerStat{{PublicKey: c.PublicKey, Endpoint: "192.0.2.10:1", LatestHandshake: now, RxBytes: worker}}, now)
		}
		record(svc)
	}
	moved := func(when string, want int64) {
		t.Helper()
		if got := movedBy(t, a, store.ClientSubject(c.ID)); got != want {
			t.Errorf("%s: %d, want %d", when, got, want)
		}
	}
	see(a, 0, 0)
	see(b, 0, -1)
	see(a, 6000, 100)
	see(b, 10, -1)
	moved("both", 6110)
	a.history.historyState = historyState{}
	see(a, 6000, 100)
	see(a, 6001, 101)
	moved("a began anew", 6112)
	see(a, 6001, 101)
	a.history.historyState = historyState{}
	see(a, 6004, 101)
	moved("a began anew, and b did nothing meanwhile", 6115)

	// The worker goes to b, and back.
	now = now.Add(2 * time.Minute)
	see(b, 10, 501)
	now = now.Add(2 * time.Minute)
	see(b, 10, 601)
	moved("the worker at b", 6615)
	now = now.Add(2 * time.Minute)
	see(a, 6004, 602)
	see(a, 6004, 603)
	moved("the worker back at a", 6617)
}

// What a client moved while nobody counted is not taken from its data of
// the days after.
func TestDataAfterGap(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	c := mkClient(t, svc, "laptop", "")
	tr := newTracker(t, svc)
	today := tr.now
	day := func(at time.Time) int64 {
		t.Helper()
		if err := svc.recordHistory(ctx, tr.now, true); err != nil {
			t.Fatal(err)
		}
		d := at.Unix() / 86400
		u, err := svc.Store.ListUsage(ctx, store.HistoryFilter{Scope: storeAll, ClientID: c.ID}, store.UsageByClient, d, d+1)
		if err != nil {
			t.Fatal(err)
		}
		if len(u) == 0 {
			return 0
		}
		return u[0].RxBytes
	}
	for _, restart := range []bool{false, true} {
		tr.now = tr.now.AddDate(0, 0, -3)
		before := tr.now
		tr.at(c, "192.0.2.10:1", 100, 0)
		tr.step(time.Minute)
		tr.at(c, "192.0.2.10:1", 107, 0)
		tr.step(time.Minute)
		had := day(before)
		if restart {
			tr.restart(true)
		}
		tr.now = today
		tr.at(c, "192.0.2.10:1", 5107, 0)
		tr.step(time.Minute)
		tr.at(c, "192.0.2.10:1", 5110, 0)
		tr.step(time.Minute)
		if n := day(today); had == 0 || n != 3 {
			t.Errorf("restarted %t: %d on the day before, %d today", restart, had, n)
		}
		today = today.AddDate(0, 0, 10)
		tr.now = today
	}
}

// A host that cannot limit speeds serves its clients all the same, and says
// that it does not limit them.
func TestSpeedsCannotBeLimited(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := alertService(t)
	loc := join(t, svc, mkLocation(t, svc, "fra"), pinOf("ab"))
	c := mkClient(t, svc, "laptop", "")
	changeSettings(t, svc, func(s *Settings) { s.FirewallBackend = firewall.BackendNone })
	limitGroup(t, svc, "", store.Bandwidth{Down: 1000}, store.Bandwidth{})
	if err := svc.Sync(ctx); err != nil {
		t.Error(err)
	}
	for _, on := range []bool{false, true} {
		if _, err := svc.SetClientsEnabled(ctx, []*store.Client{c}, on, nil); err != nil {
			t.Errorf("enabled %t: %v", on, err)
		}
	}
	if _, err := svc.Status(); err != nil || !connected(t, svc, c) {
		t.Error(err, connected(t, svc, c))
	}
	if err := svc.LimitsErr(); !errors.Is(err, firewall.ErrNoLimits) {
		t.Error(err)
	}
	if err := svc.LocationReport(ctx, loc, Report{Version: "1.0.0", Implementation: "wireguard", LimitsError: "no\nmodule"}); err != nil {
		t.Fatal(err)
	}
	if st, _ := svc.LocationStatusOf(loc.ID); st.Error != "" || st.LimitsError != "no module" {
		t.Errorf("%+v", st)
	}
	now := time.Now()
	for _, d := range []time.Duration{0, time.Minute} {
		if err := svc.checkAlerts(ctx, now.Add(d)); err != nil {
			t.Fatal(err)
		}
	}
	if got := openKinds(t, svc); len(got) != 2 || !strings.HasPrefix(got[0], AlertNotApplied) || !strings.HasPrefix(got[1], AlertNotApplied) {
		t.Error(got)
	}

	changeSettings(t, svc, func(s *Settings) { s.FirewallBackend = firewall.BackendNFTables })
	if err := svc.Sync(ctx); err != nil || svc.LimitsErr() != nil {
		t.Error(err, svc.LimitsErr())
	}
}

// The days on which a client was cut off because its data was used up are
// none on which it was not used.
func TestUnusedAndOutOfData(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	c := mkClient(t, svc, "laptop", "")
	tr := newTracker(t, svc)
	tr.at(c, "192.0.2.10:1", 0, 0)
	tr.restart(true)
	now := tr.now
	s := unusedAfter(t, svc, 30, 7)
	s.UnusedFrom = 0
	age(t, svc, now, 100)
	watch(t, svc, store.MainLocation, now, 40)
	move(t, svc, c, 1000)
	left := func() int {
		t.Helper()
		all, err := svc.UnusedClients(ctx, s, now)
		if err != nil {
			t.Fatal(err)
		}
		if u, ok := all[c.ID]; ok {
			return u.Left
		}
		return -1
	}
	if n := left(); n != 7 {
		t.Fatal(n)
	}
	limitClient(t, svc, c, dataLimit(1000, store.ActionCut, 0))
	if n := left(); n != -1 {
		t.Errorf("cut off: %d", n)
	}
	svc.disableUnused(ctx, now)
	if _, err := svc.ResetBandwidth(ctx, store.ClientSubject(c.ID)); err != nil {
		t.Fatal(err)
	}
	if n := left(); n != 30 {
		t.Errorf("served again: %d", n)
	}
	if got, err := svc.Store.GetClient(ctx, c.ID); err != nil || !got.Enabled || got.IdleFrom != now.Unix() {
		t.Errorf("%+v %v", got, err)
	}
}

// Two servers with one database: that a batch was saved, although the answer
// was lost, is known also when the other server saved one since.
func TestSavedBeforeAnotherServer(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	c := mkClient(t, svc, "laptop", "")
	limitClient(t, svc, c, dataLimit(1<<30, store.ActionCut, 0))
	tr := newTracker(t, svc)
	tr.at(c, "192.0.2.1:1", 0, 0)
	tr.step(10 * time.Second)
	tr.at(c, "192.0.2.1:1", 1000, 0)
	tr.step(10 * time.Second)
	h := &svc.history
	b := &store.HistoryBatch{Mark: h.mark + 1, Server: h.host}
	for _, u := range h.usage {
		b.Usage = append(b.Usage, *u)
	}
	for at := range h.changed {
		b.Activity = append(b.Activity, *h.counters[at])
	}
	other := &store.HistoryBatch{Mark: b.Mark + 5, Server: h.host + "-2"}
	for _, x := range []*store.HistoryBatch{b, other} {
		if err := svc.Store.SaveHistory(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	h.mark, h.unsure = b.Mark, true
	for range 2 {
		if err := svc.recordHistory(ctx, tr.now, true); err != nil {
			t.Fatal(err)
		}
	}
	if got := movedBy(t, svc, store.ClientSubject(c.ID)); got != 1000 {
		t.Errorf("moved 1000, counted %d", got)
	}
	if at, err := svc.Store.HistoryMark(ctx, other.Server); err != nil || at != other.Mark {
		t.Error(at, err)
	}
	if n, err := svc.Store.HistoryBegan(ctx); err != nil || n == 0 {
		t.Error(n, err)
	}
}

// A connection can break while the database is still saving a batch: it
// counts once, also when the server was started again since.
func TestSaveUnderWay(t *testing.T) {
	ctx := t.Context()
	for name, restarted := range map[string]bool{"goes on": false, "restarted": true} {
		t.Run(name, func(t *testing.T) {
			svc := mainService(t)
			c := mkClient(t, svc, "laptop", "")
			limitClient(t, svc, c, dataLimit(1<<30, store.ActionCut, 0))
			tr := newTracker(t, svc)
			tr.at(c, "192.0.2.1:1", 0, 0)
			tr.step(historySave + time.Second)
			tr.at(c, "192.0.2.1:1", 200, 0)
			tr.step(10 * time.Second)
			tr.at(c, "192.0.2.1:1", 1200, 0)
			tr.step(10 * time.Second)
			before := movedBy(t, svc, store.ClientSubject(c.ID))
			if before != 200 {
				t.Fatalf("saved %d", before)
			}
			// What the batch with the 1000 since changes, but the count.
			h := &svc.history
			mark := tr.now.UnixNano()
			commit := storetest.Uncommitted(t, svc.Store,
				fmt.Sprintf("UPDATE client_activity SET rx_bytes = %d WHERE client_id = '' AND location_id = ''", mark),
				fmt.Sprintf("UPDATE client_activity SET rx_bytes = %d WHERE client_id = '' AND location_id LIKE 'mark%%'", mark),
				fmt.Sprintf("UPDATE client_activity SET rx_bytes = 1200 WHERE client_id = '%s'", c.ID))
			if h.mark, h.unsure = mark, true; restarted {
				h.historyState = historyState{}
			}
			go func() {
				time.Sleep(500 * time.Millisecond)
				commit()
			}()
			if err := svc.recordHistory(ctx, tr.now, true); err != nil {
				t.Fatal(err)
			}
			if got := movedBy(t, svc, store.ClientSubject(c.ID)); got != before {
				t.Errorf("counted %d again", got-before)
			}
		})
	}
}

// What tells one batch from the next is not the same twice, also after a
// clock that was ahead.
func TestMarkOfNextBatch(t *testing.T) {
	ctx := t.Context()
	svc := mainService(t)
	tr := newTracker(t, svc)
	c := mkClient(t, svc, "laptop", "")
	now := tr.now
	saves := func(at time.Time, rx int64) {
		t.Helper()
		tr.now = at
		tr.at(c, "192.0.2.1:1", rx, 0)
		svc.Collector.Ingest([]wg.PeerStat{tr.peers[c.PublicKey]}, at)
		if err := svc.recordHistory(ctx, at, true); err != nil {
			t.Fatal(err)
		}
	}
	saves(now.Add(5*time.Minute), 100)
	h := &svc.history
	own := h.mark
	// Another server, whose mark is lower, saved since.
	if err := svc.Store.SaveHistory(ctx, &store.HistoryBatch{Mark: own - 1, Server: h.host + "-2"}); err != nil {
		t.Fatal(err)
	}
	h.historyState = historyState{}
	saves(now, 200)
	if h.mark == own {
		t.Error("the mark is the one of the batch before")
	}
	// The batch that puts the mark right is not saved.
	saves(now.Add(2*time.Hour), 300)
	tr.peers = map[string]wg.PeerStat{}
	h.mark, h.unsure = now.UnixNano(), true
	tr.now = now
	tr.step(time.Second)
	tr.step(historySave + time.Second)
	if at, err := svc.Store.HistorySaved(ctx); err != nil || at > tr.now.UnixNano() {
		t.Errorf("the mark stays ahead by %v (%v)", time.Unix(0, at).Sub(tr.now), err)
	}
}

// A restore does not begin the count of data anew: that would connect those
// again whose data is used up.
func TestDataCountRestored(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	c := mkClient(t, svc, "laptop", "")
	limitClient(t, svc, c, dataLimit(1000, store.ActionCut, 0))
	move(t, svc, c, 1000)
	if err := svc.Sync(ctx); err != nil || connected(t, svc, c) {
		t.Fatal(err)
	}
	d, err := svc.Store.Export(ctx, store.ExportLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.Import(ctx, d, nil); err != nil {
		t.Fatal(err)
	}
	if err := svc.Sync(ctx); err != nil || connected(t, svc, c) {
		t.Error("connected again after a restore", err)
	}
}
