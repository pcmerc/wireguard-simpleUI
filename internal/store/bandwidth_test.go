package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

func dayOf(y int, m time.Month, d int) int64 {
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Unix() / 86400
}

func TestPeriods(t *testing.T) {
	for _, tt := range []struct {
		period     string
		day        int64
		start, end int64
	}{
		{PeriodDay, dayOf(2026, 12, 31), dayOf(2026, 12, 31), dayOf(2027, 1, 1)},
		{PeriodWeek, dayOf(2026, 12, 28), dayOf(2026, 12, 28), dayOf(2027, 1, 4)}, // a Monday
		{PeriodWeek, dayOf(2027, 1, 3), dayOf(2026, 12, 28), dayOf(2027, 1, 4)},
		{PeriodMonth, dayOf(2028, 2, 29), dayOf(2028, 2, 1), dayOf(2028, 3, 1)},
		{PeriodMonth, dayOf(2026, 12, 1), dayOf(2026, 12, 1), dayOf(2027, 1, 1)},
	} {
		if s, e := PeriodStart(tt.period, tt.day), PeriodEnd(tt.period, tt.day); s != tt.start || e != tt.end*86400 {
			t.Errorf("%s of %d: from %d to %d, want %d to %d", tt.period, tt.day, s, e/86400, tt.start, tt.end)
		}
	}
}

func TestBandwidthValid(t *testing.T) {
	good := Bandwidth{Bytes: 1 << 30, Period: PeriodWeek, Action: ActionSlow, Slow: 1000, Up: 64, Down: MaxSpeed}
	for name, tt := range map[string]struct {
		change func(*Bandwidth)
		want   bool
	}{
		"good":            {func(*Bandwidth) {}, true},
		"none":            {func(b *Bandwidth) { *b = Bandwidth{} }, true},
		"only a speed":    {func(b *Bandwidth) { *b = Bandwidth{Up: 100} }, true},
		"cut off":         {func(b *Bandwidth) { b.Action, b.Slow = ActionCut, 0 }, true},
		"no period":       {func(b *Bandwidth) { b.Period = "" }, false},
		"other period":    {func(b *Bandwidth) { b.Period = "year" }, false},
		"other action":    {func(b *Bandwidth) { b.Action = "x" }, false},
		"slow to nothing": {func(b *Bandwidth) { b.Slow = 0 }, false},
		"slow for a cut":  {func(b *Bandwidth) { b.Action = ActionCut }, false},
		"negative":        {func(b *Bandwidth) { b.Bytes = -1 }, false},
		"too much":        {func(b *Bandwidth) { b.Bytes = MaxBytes + 1 }, false},
		"too slow":        {func(b *Bandwidth) { b.Up = MinSpeed - 1 }, false},
		"too fast":        {func(b *Bandwidth) { b.Down = MaxSpeed + 1 }, false},
		"period alone":    {func(b *Bandwidth) { *b = Bandwidth{Period: PeriodDay} }, false},
	} {
		b := good
		tt.change(&b)
		if b.Valid() != tt.want {
			t.Errorf("%s: valid %t", name, !tt.want)
		}
	}
}

// What is typed in is shown again as it was.
func TestBandwidthText(t *testing.T) {
	for v, want := range map[int64]string{1 << 30: "1", 322122547: "0.3", 5 << 29: "2.5", MaxBytes: "1048576", 1: "0.000000001"} {
		if got := GiB(v); got != want {
			t.Errorf("%d bytes: %s, want %s", v, got, want)
		}
	}
	if a, b := Mbit(64), Mbit(100000); a != "0.064" || b != "100" {
		t.Error(a, b)
	}
	b := Bandwidth{Bytes: 5 << 30, Period: PeriodDay, Action: ActionSlow, Slow: 512, Down: 100000}
	if got := b.String(); got != "5 GiB per day and then slowed down to 0.512 Mbit/s, download 100 Mbit/s" {
		t.Error(got)
	}
	for want, o := range map[string]OwnBandwidth{"as the groups": {}, "no limit": {Set: true}} {
		if o.String() != want {
			t.Errorf("%s: %s", want, o)
		}
	}
}

func setBandwidth(t *testing.T, s *Store, group string, clients, members Bandwidth) {
	t.Helper()
	ctx := context.Background()
	was, err := s.GroupAccess(ctx, group)
	if err != nil {
		t.Fatal(err)
	}
	want := was
	want.ClientBandwidth, want.MemberBandwidth = clients, members
	if _, _, err := s.UpdateGroupAccess(ctx, group, was, want); err != nil {
		t.Fatal(err)
	}
}

func TestWhoseBandwidth(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	cut := func(gib int64, period string) Bandwidth {
		return Bandwidth{Bytes: gib << 30, Period: period, Action: ActionCut}
	}
	var groups []*Group
	for _, n := range []string{"a", "b", "c"} {
		g := &Group{Name: n, ClientQuota: -1}
		if err := s.CreateGroup(ctx, g); err != nil {
			t.Fatal(err)
		}
		groups = append(groups, g)
	}
	setBandwidth(t, s, "", Bandwidth{Up: 100}, Bandwidth{Up: 1000})
	setBandwidth(t, s, groups[0].ID, Bandwidth{Up: 200}, Bandwidth{Bytes: 7 << 30, Period: PeriodWeek, Action: ActionCut, Up: 300, Down: 400})
	setBandwidth(t, s, groups[1].ID, Bandwidth{}, Bandwidth{Bytes: 29 << 30, Period: PeriodMonth, Action: ActionWarn, Up: 500})
	user := func(name string, own OwnBandwidth, groups ...string) *User {
		t.Helper()
		u := newUser(t, s, &User{Username: name, Role: "user", PasswordHash: "x", Bandwidth: own})
		if err := s.SetUserGroups(ctx, u.ID, groups); err != nil {
			t.Fatal(err)
		}
		return u
	}
	none, one, two, other := user("none", OwnBandwidth{}), user("one", OwnBandwidth{}, groups[0].ID),
		user("two", OwnBandwidth{}, groups[0].ID, groups[1].ID), user("other", OwnBandwidth{}, groups[2].ID)
	own := user("own", OwnBandwidth{Set: true, Bandwidth: cut(1, PeriodDay)}, groups[0].ID)
	free := user("free", OwnBandwidth{Set: true}, groups[0].ID)
	a, err := s.ReadAccess(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		u    *User
		want Bandwidth
	}{
		{none, Bandwidth{Up: 1000}},
		{one, Bandwidth{Bytes: 7 << 30, Period: PeriodWeek, Action: ActionCut, Up: 300, Down: 400}},
		// 1 GiB a day is more than 29 a month; a speed that only one of
		// the groups sets counts.
		{two, Bandwidth{Bytes: 7 << 30, Period: PeriodWeek, Action: ActionCut, Up: 500, Down: 400}},
		{other, Bandwidth{}}, // its group limits nothing
		{own, cut(1, PeriodDay)},
		{free, Bandwidth{}},
		{&User{}, Bandwidth{}},
	} {
		if got := a.UserBandwidth(tt.u.ID).Bandwidth; got != tt.want {
			t.Errorf("%s: %v, want %v", tt.u.Username, got, tt.want)
		}
	}
	for _, tt := range []struct {
		c    Client
		want Bandwidth
	}{
		{Client{ID: "1"}, Bandwidth{Up: 100}},
		{Client{ID: "2", GroupID: groups[0].ID}, Bandwidth{Up: 200}},
		{Client{ID: "3", GroupID: groups[1].ID}, Bandwidth{}},
		{Client{ID: "4", GroupID: groups[0].ID, Bandwidth: OwnBandwidth{Set: true}}, Bandwidth{}},
		{Client{ID: "5", GroupID: groups[0].ID, Bandwidth: OwnBandwidth{Set: true, Bandwidth: Bandwidth{Down: 70}}}, Bandwidth{Down: 70}},
	} {
		if got := a.ClientBandwidth(&tt.c).Bandwidth; got != tt.want {
			t.Errorf("client %s: %v, want %v", tt.c.ID, got, tt.want)
		}
	}
}

func TestBandwidthUse(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "alice", Role: "user", PasswordHash: "x",
		Bandwidth: OwnBandwidth{Set: true, Bandwidth: Bandwidth{Bytes: 1000, Period: PeriodDay, Action: ActionCut}}})
	month := OwnBandwidth{Set: true, Bandwidth: Bandwidth{Bytes: 5000, Period: PeriodMonth, Action: ActionSlow, Slow: 128, Up: 100, Down: 1000}}
	c := &Client{Name: "laptop", PublicKey: "k1", Enabled: true, OwnerID: u.ID, Bandwidth: month}
	d := &Client{Name: "phone", PublicKey: "k2", Enabled: true, OwnerID: u.ID}
	for _, x := range []*Client{c, d} {
		if err := s.CreateClient(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.GetClient(ctx, c.ID); err != nil || got.Bandwidth != month {
		t.Fatal(got.Bandwidth, err)
	}
	today := time.Now().Unix() / 86400
	save := func(mark int64, us ...Usage) {
		t.Helper()
		if err := s.SaveHistory(ctx, &HistoryBatch{Mark: mark, Usage: us}); err != nil {
			t.Fatal(err)
		}
	}
	access := func() *Access {
		t.Helper()
		a, err := s.ReadAccess(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	of := func(x *Client, day, rx, tx int64) Usage {
		return Usage{ClientID: x.ID, OwnerID: u.ID, LocationID: MainLocation, Day: day, RxBytes: rx, TxBytes: tx}
	}
	save(1, of(c, today, 300, 100), of(d, today, 0, 500))
	a := access()
	if got := a.UserBandwidth(u.ID); got.Moved != 900 || got.Over() || got.Percent() != 90 || got.Left() != 100 {
		t.Errorf("the user: %+v", got)
	}
	if got := a.ClientBandwidth(c); got.Moved != 400 || got.Ends != PeriodEnd(PeriodMonth, today) {
		t.Errorf("the client: %+v", got)
	}
	if a.OutOfData(c) || a.OutOfData(d) {
		t.Error("already out of data")
	}
	save(2, of(d, today, 0, 100))
	if a = access(); !a.OutOfData(c) || !a.OutOfData(d) {
		t.Error("the user's data is used up, and their clients work")
	}
	// What was moved on an earlier day belongs to that, also when it is
	// known only now.
	save(3, of(d, today-40, 1<<40, 0))
	if got := access().UserBandwidth(u.ID); got.Moved != 1000 {
		t.Errorf("%d", got.Moved)
	}
	save(4, of(c, today, 5000, 0))
	got := access().ClientBandwidth(c)
	if up, down := got.Speeds(); !got.Slowed() || got.Cut() || up != 100 || down != 128 {
		t.Errorf("%+v: %d, %d", got, up, down)
	}

	// One server notes it.
	if ok, err := s.NoteBandwidth(ctx, got, 100); err != nil || !ok {
		t.Error(ok, err)
	}
	if ok, err := s.NoteBandwidth(ctx, got, 100); err != nil || ok {
		t.Error("noted twice", err)
	}
	if got := access().ClientBandwidth(c); got.Noted() != 100 {
		t.Error(got.Noted())
	}

	// The count begins anew.
	was, err := s.ResetBandwidth(ctx, UserSubject(u.ID))
	if err != nil || was.Day != 6000 {
		t.Error(was, err)
	}
	if a = access(); a.UserBandwidth(u.ID).Moved != 0 || a.ClientBandwidth(c).Moved != 5400 {
		t.Error("not anew, or for others too")
	}
	save(5, of(c, today, 7, 0))
	if got := access().UserBandwidth(u.ID).Moved; got != 7 {
		t.Error(got)
	}
	// It goes on when the client is given to someone else, and back.
	bob := newUser(t, s, &User{Username: "bob", Role: "user", PasswordHash: "x"})
	cur, err := s.GetClient(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	version := ClientVersion(cur, nil)
	cur.OwnerID = bob.ID
	if err := s.UpdateClient(ctx, cur, version); err != nil {
		t.Fatal(err)
	}
	if got := access().ClientBandwidth(cur).Moved; got != 5407 {
		t.Errorf("a new owner begins with %d bytes", got)
	}
	if err := s.ClearHistory(ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := s.CountRows(ctx, "bandwidth_usage"); err != nil || n != 0 {
		t.Error(n, err)
	}
}

// The count of a period begins anew with the next one.
func TestBandwidthPeriodEnds(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	c := &Client{Name: "laptop", PublicKey: "k1", Enabled: true}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC) // a Thursday
	use := func(at time.Time, period string) int64 {
		t.Helper()
		m, err := s.MovedAt(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		return m[ClientSubject(c.ID)].In(period)
	}
	for i, n := range []int64{10, 100, 1000} { // on 3 days
		if err := s.SaveHistory(ctx, &HistoryBatch{Mark: int64(i + 1), Usage: []Usage{{ClientID: c.ID, LocationID: MainLocation, Day: at.Unix()/86400 + int64(i), RxBytes: n}}}); err != nil {
			t.Fatal(err)
		}
	}
	last := at.AddDate(0, 0, 2)
	for period, want := range map[string]int64{PeriodDay: 1000, PeriodWeek: 1110, PeriodMonth: 1100} {
		if got := use(last, period); got != want {
			t.Errorf("%s: %d, want %d", period, got, want)
		}
	}
	if d, w, m := use(last.AddDate(0, 0, 2), PeriodDay), use(last.AddDate(0, 0, 2), PeriodWeek), use(last.AddDate(0, 0, 2), PeriodMonth); d != 0 || w != 0 || m != 1100 {
		t.Error(d, w, m)
	}
}

// What a server whose clock was wrong counted does not keep others from
// counting. That of one that is in the next day already stays.
func TestBandwidthClockAhead(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	c := &Client{Name: "laptop", PublicKey: "k1", Enabled: true}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	today, mark := time.Now().Unix()/86400, int64(0)
	save := func(day, n int64) {
		t.Helper()
		mark++
		if err := s.SaveHistory(ctx, &HistoryBatch{Mark: mark, Usage: []Usage{{ClientID: c.ID, LocationID: MainLocation, Day: day, RxBytes: n}}}); err != nil {
			t.Fatal(err)
		}
	}
	moved := func(day int64) Moved {
		t.Helper()
		m, err := s.MovedAt(ctx, time.Unix(day*86400, 0))
		if err != nil {
			t.Fatal(err)
		}
		return m[ClientSubject(c.ID)]
	}
	save(today+400, 1)
	save(today, 500)
	save(today, 5)
	if m := moved(today); m.Day != 505 || m.Week != 505 || m.Month != 505 {
		t.Errorf("%+v", m)
	}
	save(today+1, 7)
	save(today, 30)
	if m := moved(today + 1); m.Day != 7 {
		t.Errorf("%+v", m)
	}
}

// A worker reports its own counters: their sum ends before it is out of the
// range of the database, which could then neither save nor read it.
func TestBandwidthCountEnds(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "alice", Role: "user", PasswordHash: "x",
		Bandwidth: OwnBandwidth{Set: true, Bandwidth: Bandwidth{Bytes: 1000, Period: PeriodMonth, Action: ActionCut}}})
	const most = 1 << 62
	today := time.Now().Unix() / 86400
	c := &Client{Name: "laptop", PublicKey: "k1", Enabled: true, OwnerID: u.ID}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	save := func(mark, n int64) {
		t.Helper()
		if err := s.SaveHistory(ctx, &HistoryBatch{Mark: mark, Usage: []Usage{
			{ClientID: c.ID, OwnerID: u.ID, LocationID: MainLocation, Day: today, RxBytes: n, TxBytes: n}}}); err != nil {
			t.Fatal(err)
		}
	}
	counted := func() int64 {
		t.Helper()
		a, err := s.ReadAccess(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got := a.UserBandwidth(u.ID); !got.Cut() {
			t.Fatal(got)
		}
		return a.UserBandwidth(u.ID).Moved
	}
	save(1, 1<<40)
	if got := counted(); got != 1<<41 {
		t.Fatal(got)
	}
	for _, before := range []string{"4611686018427387000", "4611686018427387904"} {
		storetest.Exec(t, s, `UPDATE bandwidth_usage SET month_bytes = `+before)
		storetest.Exec(t, s, `UPDATE client_usage SET rx_bytes = 9223372036854775800, tx_bytes = 1`)
		if got := counted(); got > most {
			t.Fatal(before, got)
		}
		save(2, 1<<40)
		if got := counted(); got != most {
			t.Fatal(before, got)
		}
	}
	if got, err := s.ListUsage(ctx, HistoryFilter{Scope: ClientScope{All: true}}, UsageByDay, today, today); err != nil || len(got) != 1 || got[0].RxBytes != most || got[0].TxBytes != 1<<40+1 {
		t.Error(got, err)
	}
	usedBy := func() []ClientUse {
		t.Helper()
		a, err := s.ReadAccess(ctx)
		if err != nil {
			t.Fatal(err)
		}
		by, err := s.UsedBy(ctx, u.ID, a.UserBandwidth(u.ID), false, 5)
		if err != nil {
			t.Fatal(err)
		}
		return by
	}
	if by := usedBy(); len(by) != 1 || by[0].Bytes != most {
		t.Error(by)
	}
	if _, err := s.ResetBandwidth(ctx, UserSubject(u.ID)); err != nil {
		t.Fatal(err)
	}
	// What it moved before is not of what is counted anew.
	if save(3, 1000); len(usedBy()) != 0 {
		t.Error(usedBy())
	}
	// The sums over many clients and days are not in whole numbers.
	for i := range 5 {
		storetest.Exec(t, s, fmt.Sprintf(`INSERT INTO client_usage (client_id, owner_id, location_id, day, rx_bytes, tx_bytes) VALUES ('%s', '%s', 'l%d', %d, %d, 7)`,
			c.ID, u.ID, i, today-1, int64(1)<<62))
	}
	for _, by := range []UsageBy{UsageByClient, UsageByDay} {
		got, err := s.ListUsage(ctx, HistoryFilter{Scope: ClientScope{All: true}}, by, today-1, today-1)
		if err != nil || len(got) != 1 || got[0].RxBytes != most || got[0].TxBytes != 35 {
			t.Fatal(got, err)
		}
	}
}
