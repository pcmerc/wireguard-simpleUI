package store_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
)

// What is recorded of a client is of that client, location, owner and day
// alone, and an owner sees only what is from their own time.
func TestHistoryApart(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	bob, eve := newUser(t, s, &User{Username: "bob", Role: "user"}), newUser(t, s, &User{Username: "eve", Role: "user"})
	var ids []string
	for i, o := range []string{eve.ID, bob.ID} { // the first was bob's before
		c := &Client{Name: fmt.Sprint("c", i), PublicKey: fmt.Sprint("pub", i), Enabled: true, OwnerID: o, Addresses: []string{fmt.Sprintf("10.8.0.%d/32", i+2)}}
		if err := s.CreateClient(ctx, c); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, c.ID)
	}
	day := time.Now().Unix() / 86400
	at := day * 86400
	if err := s.BeginHistory(ctx, 1); err != nil {
		t.Fatal(err)
	}
	// Each has its own amount, a power of two, twice.
	var usage []Usage
	var activity []Activity
	var conns []*Connection
	n := int64(1)
	for _, id := range ids {
		for _, loc := range []string{"l1", "l2"} {
			for _, owner := range []string{bob.ID, eve.ID} {
				for _, d := range []int64{day - 1, day} {
					usage = append(usage, Usage{ClientID: id, OwnerID: owner, LocationID: loc, Day: d, RxBytes: n, TxBytes: 2 * n})
					n *= 2
				}
			}
			activity = append(activity, Activity{ClientID: id, LocationID: loc, RxBytes: n, TxBytes: n, LastSeen: at + n%1000, OwnerID: eve.ID, Server: "s"})
			n *= 2
		}
	}
	for i, x := range []struct{ id, owner, network string }{{ids[0], bob.ID, "n1"}, {ids[0], eve.ID, "n3"}, {ids[1], bob.ID, "n4"}, {ids[1], bob.ID, "n2"}} {
		conns = append(conns, &Connection{ClientID: x.id, OwnerID: x.owner, LocationID: "l1", Address: "192.0.2.1", Network: x.network, StartedAt: at + int64(i), LastSeen: at + 10*int64(i)})
	}
	for mark := range int64(2) {
		if err := s.SaveHistory(ctx, &HistoryBatch{Usage: usage, Activity: activity, New: conns, Mark: mark + 7, Server: fmt.Sprint("server", mark)}); err != nil {
			t.Fatal(err)
		}
		if mark == 0 {
			for i, c := range conns {
				if c.NewNetwork != (i == 3) {
					t.Errorf("connection %d: %+v", i, c)
				}
			}
		}
		conns = nil
	}
	for i := range 2 {
		if m, err := s.HistoryMark(ctx, fmt.Sprint("server", i)); err != nil || m != int64(i)+7 {
			t.Errorf("mark %d: %d %v", i, m, err)
		}
	}
	if m, err := s.HistorySaved(ctx); err != nil || m != 8 {
		t.Errorf("mark: %d %v", m, err)
	}
	if b, err := s.HistoryBegan(ctx); err != nil || b != 1 {
		t.Errorf("began: %d %v", b, err)
	}
	got, err := s.ClientActivity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range activity {
		if !slices.Contains(got, a) {
			t.Errorf("%+v is not in %+v", a, got)
		}
	}
	sum := func(is func(u Usage) bool) (rx int64) {
		for _, u := range usage {
			if is(u) {
				rx += 2 * u.RxBytes
			}
		}
		return rx
	}
	all := ClientScope{All: true}
	for _, d := range []int64{day - 1, day} {
		list, err := s.ListUsage(ctx, HistoryFilter{Scope: all}, UsageByClient, d, d)
		if err != nil || len(list) != 2 {
			t.Fatal(list, err)
		}
		for _, u := range list {
			if want := sum(func(x Usage) bool { return x.ClientID == u.ClientID && x.Day == d }); u.RxBytes != want || u.TxBytes != 2*want {
				t.Errorf("day %d: %+v, want %d", d, u, want)
			}
		}
	}
	for _, o := range []string{bob.ID, eve.ID} {
		list, err := s.ListUsage(ctx, HistoryFilter{Scope: ClientScope{OwnerID: o}}, UsageByDay, day, day)
		id := ids[1]
		if o == eve.ID {
			id = ids[0]
		}
		if want := sum(func(x Usage) bool { return x.ClientID == id && x.OwnerID == o && x.Day == day }); err != nil || len(list) != 1 || list[0].RxBytes != want {
			t.Errorf("of the owner: %+v %v, want %d", list, err, want)
		}
		uses, err := s.UsedBy(ctx, o, BandwidthUse{Start: day, Moved: 1 << 60}, false, 9)
		if err != nil || len(uses) != 2 {
			t.Fatal(uses, err)
		}
		for _, u := range uses {
			if want := 3 * sum(func(x Usage) bool { return x.ClientID == u.ID && x.OwnerID == o && x.Day == day }); u.Bytes != want {
				t.Errorf("used: %+v, want %d", u, want)
			}
		}
	}
	for _, x := range []struct {
		name string
		f    HistoryFilter
		want []int
	}{
		{"all", HistoryFilter{Scope: all}, []int{3, 2, 1, 0}},
		{"bob", HistoryFilter{Scope: ClientScope{OwnerID: bob.ID}}, []int{3, 2}},
		{"eve", HistoryFilter{Scope: ClientScope{OwnerID: eve.ID}}, []int{1}},
		{"from", HistoryFilter{Scope: all, From: at + 20}, []int{3, 2}},
		{"to", HistoryFilter{Scope: all, To: at + 2}, []int{1, 0}},
		{"new", HistoryFilter{Scope: all, NewOnly: true}, []int{3}},
	} {
		list, total, err := s.ListConnections(ctx, x.f, 10, 0)
		var got []int
		for _, c := range list {
			got = append(got, int(c.StartedAt-at))
		}
		if err != nil || total != len(x.want) || !slices.Equal(got, x.want) {
			t.Errorf("%s: %v %d %v", x.name, got, total, err)
		}
	}
	seen, err := s.LastSeen(ctx, ClientScope{OwnerID: bob.ID})
	if err != nil || len(seen) != 1 || seen[ids[1]] != at+30 {
		t.Errorf("bob: %v %v", seen, err)
	}
}

// A problem is one of its kind and subject, a message one of its channel,
// and what one has ended stays with it.
func TestAlertsApart(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	var ch []*AlertChannel
	for i := range 3 {
		c := &AlertChannel{ID: fmt.Sprint("c", i), Name: fmt.Sprint("c", i), Format: "json", Target: "t", Kinds: []string{"down", "full"}, Enabled: true}
		if err := s.CreateAlertChannel(ctx, c); err != nil {
			t.Fatal(err)
		}
		ch = append(ch, c)
	}
	at := time.Now().Unix()
	raise := func(kind, subject string, at int64, want bool) *Alert {
		t.Helper()
		a := &Alert{Kind: kind, Subject: subject, RaisedAt: at, Server: "s"}
		if ok, err := s.RaiseAlert(ctx, a); err != nil || ok != want {
			t.Fatal(kind, subject, ok, err)
		}
		return a
	}
	a := raise("down", "l1", at, true)
	b := raise("down", "l2", at+1, true)
	c := raise("full", "l3", at+2, true)
	if ok, err := s.RaiseAlert(ctx, &Alert{Kind: "new", Subject: "l1", RaisedAt: at, Once: true}); err != nil || !ok {
		t.Error("another kind, once:", ok, err)
	}
	raise("down", "l1", at+3, false)
	// waiting returns what waits for a channel, sending it all.
	waiting := func(c *AlertChannel) string {
		t.Helper()
		var out []string
		for {
			to, m, err := s.TakeAlertMessage(ctx, c.ID, at+10, func(int64) int64 { return 60 })
			if errors.Is(err, ErrNotFound) {
				return strings.Join(out, " ")
			} else if err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprint(m.Alert.Kind, "-", m.Alert.Subject, "-", m.Resolved))
			if err := s.AlertMessageSent(ctx, to, m, at+10); err != nil {
				t.Fatal(err)
			}
			if len(out) > 9 {
				t.Fatal(out)
			}
		}
	}
	const three = "down-l1-false down-l2-false full-l3-false"
	if got := waiting(ch[0]); got != three {
		t.Errorf("first: %s", got)
	}
	// Turned off, it forgets what waits for it, and no other does.
	off := *ch[1]
	off.Enabled = false
	if err := s.UpdateAlertChannel(ctx, &off, ChannelVersion(ch[1])); err != nil {
		t.Fatal(err)
	}
	if got := waiting(ch[2]); got != three {
		t.Errorf("third: %s", got)
	}
	a.ResolvedAt = at + 5
	for range 2 {
		if err := s.ResolveAlert(ctx, a, true); err != nil {
			t.Fatal(err)
		}
	}
	for i, want := range []string{"down-l1-true", "", "down-l1-true"} {
		if got := waiting(ch[i]); got != want {
			t.Errorf("channel %d: %q", i, got)
		}
	}
	raise("down", "l1", at+6, true) // again, since it ended
	if got := waiting(ch[0]); got != "down-l1-false" {
		t.Errorf("again: %q", got)
	}
	open, err := s.OpenAlerts(ctx)
	if err == nil && len(open) == 4 { // without what is only told once, and the one that is back
		open = slices.DeleteFunc(open, func(x *Alert) bool { return x.Kind == "new" || x.Subject == "l1" })
	}
	if err != nil || len(open) != 2 || open[0].ID != b.ID || open[1].ID != c.ID {
		t.Errorf("open: %v %v", open, err)
	}
	b.ResolvedAt = at + 50
	if err := s.ResolveAlert(ctx, b, false); err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeAlerts(ctx, at+20); err != nil {
		t.Fatal(err)
	}
	past, err := s.PastAlerts(ctx, 9)
	if err != nil || len(past) != 1 || past[0].ID != b.ID {
		t.Errorf("past: %v %v", past, err)
	}
	if open, err = s.OpenAlerts(ctx); err != nil || len(open) != 3 || !slices.ContainsFunc(open, func(x *Alert) bool { return x.ID == c.ID }) {
		t.Errorf("open: %v %v", open, err)
	}
}

// When a client was given time is of that client alone, and never set back.
func TestNotUnusedOfThoseAlone(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	var ids []string
	for i := range 3 {
		c := &Client{Name: fmt.Sprint("c", i), PublicKey: fmt.Sprint("pub", i), Enabled: true}
		if err := s.CreateClient(ctx, c); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, c.ID)
	}
	at := time.Now().Unix()
	for _, x := range []struct {
		ids []string
		at  int64
	}{{ids[:2], at + 100}, {ids[1:2], at + 200}, {ids[:2], at + 150}} {
		if err := s.NotUnusedUntil(ctx, x.ids, x.at); err != nil {
			t.Fatal(err)
		}
	}
	for i, want := range []int64{150, 200, 0} {
		if c, err := s.GetClient(ctx, ids[i]); err != nil || want > 0 && c.IdleFrom != at+want || want == 0 && c.IdleFrom > at+5 {
			t.Errorf("%d: %+v %v", i, c, err)
		}
	}
}

// A passkey is renamed, removed and used as itself, whatever others the
// account has.
func TestPasskeyAlone(t *testing.T) {
	ctx := context.Background()
	s := openSite(t)
	u := newUser(t, s, &User{Username: "bob", Role: "user"})
	if err := s.CreateSession(ctx, newSession("s1", u.ID), SessionFor{}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"k1", "k2"} {
		if _, err := s.AddPasskey(ctx, newPasskey(u.ID, id), codes("a"), "s1"); err != nil {
			t.Fatal(err)
		}
	}
	for what, err := range map[string]error{
		"rename": s.RenamePasskey(ctx, u.ID, "k3", "x"),
		"delete": s.DeletePasskey(ctx, u.ID, "k3", FactorRule{}, "s1"),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s one that is not there: %v", what, err)
		}
	}
	if err := s.RenamePasskey(ctx, u.ID, "k1", "Laptop"); err != nil {
		t.Fatal(err)
	}
	keys, err := s.ListPasskeys(ctx, u.ID)
	if err != nil || len(keys) != 2 || keys[0].Name != "Laptop" || keys[1].Name != "key k2" {
		t.Errorf("%+v %v", keys, err)
	}
}

// Locking a client locks no other, and those that nobody can unlock are the
// enabled ones of the group alone.
func TestLockOneClient(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	g, u, c := gated(t, s, "bob")
	at := time.Now()
	second := &Client{Name: "second", PublicKey: "k2", Enabled: true, GroupID: g.ID, OwnerID: u.ID}
	for _, x := range []*Client{second, {Name: "nobody's", PublicKey: "k3", Enabled: true, GroupID: g.ID}, {Name: "off", PublicKey: "k4", GroupID: g.ID}, {Name: "elsewhere", PublicKey: "k5", Enabled: true}} {
		if err := s.CreateClient(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	if names, err := s.ClientsWithoutOwner(ctx, g.ID); err != nil || !slices.Equal(names, []string{"nobody's"}) {
		t.Errorf("%v %v", names, err)
	}
	for _, x := range []*Client{c, second} {
		if _, err := s.UnlockClient(ctx, x, u.ID, "bob", at); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.LockClient(ctx, c.ID, u.ID); err != nil {
		t.Fatal(err)
	}
	if !locked(t, s, c.ID, at) || locked(t, s, second.ID, at) {
		t.Error("not the one that was locked")
	}
	if err := s.LockClient(ctx, c.ID, u.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("again: %v", err)
	}
}

// A sign-in with an identity of the provider that is not the account's gives
// no session for it, nor is one shown that the clock has not reached.
func TestSessionForItsIdentity(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Role: "user"})
	if err := s.LinkSSOIdentity(ctx, &SSOIdentity{Provider: "corp", Subject: "bob", UserID: u.ID}); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Unix()
	session := func(id string, made, used int64) *Session {
		return &Session{IDHash: id, UserID: u.ID, CreatedAt: made, LastSeen: used, ExpiresAt: at + 7200}
	}
	for sub, want := range map[string]error{"bob": nil, "eve": ErrUserChanged, "": ErrUserChanged} {
		if err := s.CreateSession(ctx, session("s-"+sub, at, at), SessionFor{SSOProvider: "corp", SSOSubject: sub}); !errors.Is(err, want) {
			t.Errorf("%q: %v", sub, err)
		}
	}
	for id, x := range map[string][2]int64{"made": {at + 3600, at}, "used": {at, at + 3600}} {
		if err := s.CreateSession(ctx, session(id, x[0], x[1]), SessionFor{}); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.ListSessions(ctx, u.ID, at, at-60)
	if err != nil || len(list) != 1 || list[0].IDHash != "s-bob" {
		t.Errorf("%d %v", len(list), err)
	}
}
