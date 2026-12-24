package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Bandwidth limits how much and how fast a client, or a user with all their
// clients together, can send and receive. Each part of it is optional.
type Bandwidth struct {
	// Bytes, when not 0, is how much can be sent and received together in
	// a Period, and Action what happens when that is used up.
	Bytes  int64  `json:"bytes,omitempty"`
	Period string `json:"period,omitempty"`
	Action string `json:"action,omitempty"`
	Slow   int    `json:"slow,omitempty"` // kbit/s in each direction then (ActionSlow)
	// Up and Down are how fast a client can send and receive at any time,
	// in kbit/s; 0: any speed.
	Up   int `json:"up,omitempty"`
	Down int `json:"down,omitempty"`
}

// The periods, which begin at midnight UTC, weeks on Monday.
const (
	PeriodDay   = "day"
	PeriodWeek  = "week"
	PeriodMonth = "month"
)

// What happens when the data is used up, until the period ends.
const (
	ActionCut  = "cut"  // the clients are cut off
	ActionSlow = "slow" // they are slowed down
	ActionWarn = "warn" // nothing: the user is told
)

// The bounds of a Bandwidth. The speeds are those the firewall takes.
const (
	MaxBytes = 1 << 50
	MinSpeed = 64
	MaxSpeed = 10_000_000
)

// Periods and Actions are the values of Bandwidth.Period and Action, as the
// forms list them.
var (
	Periods = []string{PeriodDay, PeriodWeek, PeriodMonth}
	Actions = []string{ActionCut, ActionSlow, ActionWarn}
)

// Valid reports whether b can be saved.
func (b Bandwidth) Valid() bool {
	speed := func(v int) bool { return v >= MinSpeed && v <= MaxSpeed }
	if b.Up != 0 && !speed(b.Up) || b.Down != 0 && !speed(b.Down) {
		return false
	}
	if b.Bytes == 0 {
		return b.Period == "" && b.Action == "" && b.Slow == 0
	}
	if b.Bytes < 0 || b.Bytes > MaxBytes || !slices.Contains(Periods, b.Period) || !slices.Contains(Actions, b.Action) {
		return false
	}
	if b.Action == ActionSlow {
		return speed(b.Slow)
	}
	return b.Slow == 0
}

// shortest writes v/unit with as few decimals as give v again.
func shortest(v int64, unit float64) string {
	for digits := range 10 {
		s := strconv.FormatFloat(float64(v)/unit, 'f', digits, 64)
		if f, err := strconv.ParseFloat(s, 64); err == nil && int64(math.Round(f*unit)) == v {
			return s
		}
	}
	return strconv.FormatFloat(float64(v)/unit, 'f', -1, 64)
}

// GiB writes an amount of data in GiB, and Mbit a speed in Mbit/s, as they
// are typed in.
func GiB(bytes int64) string { return shortest(bytes, 1<<30) }
func Mbit(kbit int) string   { return shortest(int64(kbit), 1000) }

// String writes b as the audit log has it.
func (b Bandwidth) String() string {
	var parts []string
	if b.Bytes > 0 {
		then := map[string]string{ActionCut: "cut off", ActionSlow: "slowed down to " + Mbit(b.Slow) + " Mbit/s", ActionWarn: "only told"}[b.Action]
		parts = append(parts, GiB(b.Bytes)+" GiB per "+b.Period+" and then "+then)
	}
	if b.Down > 0 {
		parts = append(parts, "download "+Mbit(b.Down)+" Mbit/s")
	}
	if b.Up > 0 {
		parts = append(parts, "upload "+Mbit(b.Up)+" Mbit/s")
	}
	if len(parts) == 0 {
		return "no limit"
	}
	return strings.Join(parts, ", ")
}

func (b Bandwidth) encode() string {
	if b == (Bandwidth{}) {
		return ""
	}
	out, _ := json.Marshal(b)
	return string(out)
}

// decodeBandwidth is lenient: what cannot be read does not limit anything,
// and does not keep the clients from being read.
func decodeBandwidth(s string) Bandwidth {
	var b Bandwidth
	if s == "" || json.Unmarshal([]byte(s), &b) != nil || !b.Valid() {
		return Bandwidth{}
	}
	return b
}

// OwnBandwidth is the Bandwidth of one client or user, which counts instead
// of that of their groups when Set, also when it limits nothing.
type OwnBandwidth struct {
	Set bool `json:"set,omitempty"`
	Bandwidth
}

func (o OwnBandwidth) String() string {
	if !o.Set {
		return "as the groups"
	}
	return o.Bandwidth.String()
}

func (o OwnBandwidth) encode() string {
	switch {
	case !o.Set:
		return ""
	case o.Bandwidth == Bandwidth{}:
		return "{}"
	default:
		return o.Bandwidth.encode()
	}
}

func decodeOwnBandwidth(s string) OwnBandwidth {
	return OwnBandwidth{Set: s != "", Bandwidth: decodeBandwidth(s)}
}

// Scan and Value store an OwnBandwidth in a column.
func (o *OwnBandwidth) Scan(v any) error {
	var s sql.NullString
	err := s.Scan(v)
	*o = decodeOwnBandwidth(s.String)
	return err
}

// perDay returns how much b allows on average, to compare data limits with
// different periods.
func (b Bandwidth) perDay() float64 {
	return float64(b.Bytes) / map[string]float64{PeriodDay: 1, PeriodWeek: 7, PeriodMonth: 30.4}[b.Period]
}

// wider returns what counts for a member of two groups: of each limit the
// higher one that is set.
func (b Bandwidth) wider(o Bandwidth) Bandwidth {
	r := b
	rank := map[string]int{ActionCut: 1, ActionSlow: 2, ActionWarn: 3}
	if o.Bytes > 0 && (b.Bytes == 0 || o.perDay() > b.perDay() || o.perDay() == b.perDay() && (rank[o.Action] > rank[b.Action] || rank[o.Action] == rank[b.Action] && o.Slow > b.Slow)) {
		r.Bytes, r.Period, r.Action, r.Slow = o.Bytes, o.Period, o.Action, o.Slow
	}
	r.Up, r.Down = max(b.Up, o.Up), max(b.Down, o.Down)
	return r
}

// PeriodStart returns the first day of the period that day is in: both are
// days since 1970-01-01, in UTC.
func PeriodStart(period string, day int64) int64 {
	switch period {
	case PeriodWeek:
		return day - (day+3)%7 // that was a Thursday
	case PeriodMonth:
		return day - int64(time.Unix(day*86400, 0).UTC().Day()) + 1
	default:
		return day
	}
}

// PeriodEnd returns when the period that day is in ends.
func PeriodEnd(period string, day int64) int64 {
	start := PeriodStart(period, day)
	switch period {
	case PeriodWeek:
		start += 7
	case PeriodMonth:
		return time.Unix(start*86400, 0).UTC().AddDate(0, 1, 0).Unix()
	default:
		start++
	}
	return start * 86400
}

// Moved is how much a client or a user moved in the present periods.
type Moved struct {
	Day, Week, Month int64
	// Noted is how full the data limit was when that was last noted, in
	// percent, and NotedFrom the first day of the period then.
	Noted, NotedFrom int64
}

// In returns how much was moved in the present period.
func (m Moved) In(period string) int64 {
	switch period {
	case PeriodDay:
		return m.Day
	case PeriodWeek:
		return m.Week
	default:
		return m.Month
	}
}

// ClientSubject and UserSubject name whom traffic is counted for.
func ClientSubject(id string) string { return "c:" + id }
func UserSubject(id string) string   { return "u:" + id }

// BandwidthUse is a Bandwidth and how much of it is used.
type BandwidthUse struct {
	Bandwidth
	Subject string
	Moved   int64 // in the present period of the data limit
	Start   int64 // its first day
	Ends    int64 // when it ends, and the count begins anew
	noted   Moved
}

// Before reports whether some of it can have been moved before the client c,
// whose data it is, was given to its owner: they are not told how much.
func (u BandwidthUse) Before(c *Client) bool {
	return u.Bytes > 0 && c.OwnedFrom >= u.Start*86400
}

// Over reports whether the data is used up.
func (u BandwidthUse) Over() bool { return u.Bytes > 0 && u.Moved >= u.Bytes }

// Cut reports whether the clients are cut off because of it.
func (u BandwidthUse) Cut() bool { return u.Over() && u.Action == ActionCut }

// Slowed reports whether the clients are slowed down because of it.
func (u BandwidthUse) Slowed() bool { return u.Over() && u.Action == ActionSlow }

// Percent returns how much of the data is used, at most 100.
func (u BandwidthUse) Percent() int64 {
	if u.Bytes <= 0 {
		return 0
	}
	return int64(min(float64(u.Moved)/float64(u.Bytes)*100, 100))
}

// Speeds returns how fast the clients can send and receive now, in kbit/s; 0:
// at any speed.
func (u BandwidthUse) Speeds() (up, down int) {
	up, down = u.Up, u.Down
	if u.Slowed() {
		slow := func(v int) int {
			if v == 0 {
				return u.Slow
			}
			return min(v, u.Slow)
		}
		up, down = slow(up), slow(down)
	}
	return up, down
}

// Left returns how much data is left.
func (u BandwidthUse) Left() int64 { return max(u.Bytes-u.Moved, 0) }

// Noted returns how full the data limit was, in percent, when that was last
// noted in this period (see NoteBandwidth).
func (u BandwidthUse) Noted() int64 {
	if u.noted.NotedFrom != u.Start {
		return 0
	}
	return u.noted.Noted
}

// BandwidthPolicy says what counts for whom.
type BandwidthPolicy struct {
	Clients map[string]Bandwidth    // group ID -> of each of its clients
	Members map[string]Bandwidth    // group ID -> of each of its members, with all their clients
	Users   map[string]OwnBandwidth // user ID -> their own
	Groups  map[string][]string     // user ID -> group IDs, when Members has any
	Moved   map[string]Moved        // subject -> what it moved, when there is a data limit
	Day     int64                   // for which Moved is
	Data    bool                    // whether there is a data limit
}

func (p *BandwidthPolicy) use(b Bandwidth, subject string) BandwidthUse {
	u := BandwidthUse{Bandwidth: b, Subject: subject}
	if b.Bytes > 0 {
		u.noted = p.Moved[subject]
		u.Moved, u.Start, u.Ends = u.noted.In(b.Period), PeriodStart(b.Period, p.Day), PeriodEnd(b.Period, p.Day)
	}
	return u
}

// ClientBandwidth returns the limits of the client c alone.
func (a *Access) ClientBandwidth(c *Client) BandwidthUse {
	b := c.Bandwidth.Bandwidth
	if !c.Bandwidth.Set {
		b = a.Bandwidth.Clients[a.PolicyGroup(c.GroupID)]
	}
	return a.Bandwidth.use(b, ClientSubject(c.ID))
}

// UserBandwidth returns the limits of the user id with all their clients;
// none for the ID "".
func (a *Access) UserBandwidth(id string) BandwidthUse {
	var b Bandwidth
	if own := a.Bandwidth.Users[id]; own.Set {
		b = own.Bandwidth
	} else if id != "" {
		b = a.Bandwidth.ofGroups(a.Bandwidth.Groups[id])
	}
	return a.Bandwidth.use(b, UserSubject(id))
}

// ofGroups returns the limits of a member of groups: those of users without
// a group when there are none.
func (p *BandwidthPolicy) ofGroups(groups []string) Bandwidth {
	if len(groups) == 0 {
		return p.Members[""]
	}
	var b Bandwidth
	for _, g := range groups {
		b = b.wider(p.Members[g])
	}
	return b
}

// OutOfData reports whether the client c is not served because its data, or
// its owner's, is used up.
func (a *Access) OutOfData(c *Client) bool {
	return a.Bandwidth.Data && (a.ClientBandwidth(c).Cut() || a.UserBandwidth(c.OwnerID).Cut())
}

func (s *Store) bandwidthRules(ctx context.Context, tx querier, at time.Time) (BandwidthPolicy, error) {
	p := BandwidthPolicy{Clients: map[string]Bandwidth{}, Members: map[string]Bandwidth{}, Users: map[string]OwnBandwidth{}, Day: at.Unix() / 86400}
	each := func(query string, args []any, f func(id, a, b string)) error {
		rows, err := s.query(ctx, tx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, a, b string
			if err := rows.Scan(&id, &a, &b); err != nil {
				return err
			}
			f(id, a, b)
		}
		return rows.Err()
	}
	if err := each(`SELECT group_id, client_bandwidth, member_bandwidth FROM group_policies WHERE client_bandwidth <> '' OR member_bandwidth <> ''`, nil, func(id, a, b string) {
		if x := decodeBandwidth(a); x != (Bandwidth{}) {
			p.Clients[id] = x
			p.Data = p.Data || x.Bytes > 0
		}
		if x := decodeBandwidth(b); x != (Bandwidth{}) {
			p.Members[id] = x
			p.Data = p.Data || x.Bytes > 0
		}
	}); err != nil {
		return p, err
	}
	if err := each(`SELECT id, bandwidth, '' FROM app_users WHERE bandwidth <> ''`, nil, func(id, a, _ string) {
		x := decodeOwnBandwidth(a)
		p.Users[id] = x
		p.Data = p.Data || x.Bytes > 0
	}); err != nil {
		return p, err
	}
	if len(p.Members) > 0 {
		var err error
		if p.Groups, err = s.pairsIn(ctx, tx, `SELECT user_id, group_id FROM group_members ORDER BY user_id, group_id`); err != nil {
			return p, err
		}
	}
	if !p.Data {
		if err := each(`SELECT DISTINCT bandwidth, '', '' FROM clients WHERE bandwidth <> ''`, nil, func(a, _, _ string) {
			p.Data = p.Data || decodeBandwidth(a).Bytes > 0
		}); err != nil {
			return p, err
		}
	}
	return p, nil
}

func (s *Store) readBandwidth(ctx context.Context, tx *sql.Tx, at time.Time) (BandwidthPolicy, error) {
	p, err := s.bandwidthRules(ctx, tx, at)
	if err != nil || !p.Data {
		return p, err
	}
	p.Moved, err = s.moved(ctx, tx, p.Day, ``)
	return p, err
}

// BandwidthRules returns what counts for whom, without what was moved.
func (s *Store) BandwidthRules(ctx context.Context) (BandwidthPolicy, error) {
	return s.bandwidthRules(ctx, s.db, time.Now())
}

// SameRules reports whether p and o say the same, whatever was moved. The
// limits that clients have themselves are not in them.
func (p BandwidthPolicy) SameRules(o BandwidthPolicy) bool {
	return p.Data == o.Data && maps.Equal(p.Clients, o.Clients) && maps.Equal(p.Members, o.Members) &&
		maps.Equal(p.Users, o.Users) && maps.EqualFunc(p.Groups, o.Groups, slices.Equal[[]string])
}

// HasDataLimits reports whether there is any limit of data.
func (s *Store) HasDataLimits(ctx context.Context) (bool, error) {
	p, err := s.BandwidthRules(ctx)
	return p.Data, err
}

// maxCounted is where the count of what a client or user moved ends, more
// than any limit: a worker reports its own counters, and a sum that is not in
// the range of its column can be neither saved nor read.
const maxCounted = 1 << 62

// addCounted returns a + b, two counts, or maxCounted when that is less.
func addCounted(a, b int64) int64 {
	a, b = min(max(a, 0), maxCounted), min(max(b, 0), maxCounted)
	return min(a+b, maxCounted)
}

func (s *Store) moved(ctx context.Context, q querier, day int64, where string, args ...any) (map[string]Moved, error) {
	rows, err := s.query(ctx, q, `SELECT subject, day_start, day_bytes, week_start, week_bytes, month_start, month_bytes, noted, noted_from FROM bandwidth_usage `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Moved{}
	for rows.Next() {
		var subject string
		var m Moved
		var ds, ws, ms int64
		if err := rows.Scan(&subject, &ds, &m.Day, &ws, &m.Week, &ms, &m.Month, &m.Noted, &m.NotedFrom); err != nil {
			return nil, err
		}
		if ds != PeriodStart(PeriodDay, day) {
			m.Day = 0
		}
		if ws != PeriodStart(PeriodWeek, day) {
			m.Week = 0
		}
		if ms != PeriodStart(PeriodMonth, day) {
			m.Month = 0
		}
		out[subject] = m
	}
	return out, rows.Err()
}

// countBandwidth adds usage to what clients and users moved. What a client
// moved goes on to count when it gets another owner: whoever may give it
// away could begin the count anew otherwise.
func (s *Store) countBandwidth(ctx context.Context, tx *sql.Tx, usage []Usage) error {
	type key struct {
		subject string
		day     int64
	}
	sum := map[key]int64{}
	for _, u := range usage {
		add := func(subject string) {
			k := key{subject, u.Day}
			sum[k] = addCounted(sum[k], addCounted(u.RxBytes, u.TxBytes))
		}
		if u.ClientID != "" {
			add(ClientSubject(u.ClientID))
		}
		if u.OwnerID != "" {
			add(UserSubject(u.OwnerID))
		}
	}
	keys := make([]key, 0, len(sum))
	for k := range sum {
		keys = append(keys, k)
	}
	// In one order, so that two servers do not wait for each other.
	slices.SortFunc(keys, func(a, b key) int {
		if a.subject != b.subject {
			if a.subject < b.subject {
				return -1
			}
			return 1
		}
		return int(a.day - b.day)
	})
	// Counts that begin later than tomorrow are of a server whose clock was
	// wrong: they would keep those of today from being kept.
	tomorrow := now()/86400 + 1
	for _, k := range keys {
		n := sum[k]
		set, args := "", []any{}
		starts := []any{}
		for i, period := range Periods {
			start := PeriodStart(period, k.day)
			// The bytes first: MySQL compares with what it has set so far.
			set += fmt.Sprintf(`%[1]s_bytes = CASE WHEN %[1]s_start = ? AND %[1]s_bytes > ? THEN ? WHEN %[1]s_start = ? THEN %[1]s_bytes + ? WHEN %[1]s_start < ? OR %[1]s_start > ? THEN ? ELSE %[1]s_bytes END, %[1]s_start = CASE WHEN %[1]s_start < ? OR %[1]s_start > ? THEN ? ELSE %[1]s_start END`, period)
			if i < len(Periods)-1 {
				set += ", "
			}
			last := max(start, PeriodStart(period, tomorrow))
			args = append(args, start, maxCounted-n, int64(maxCounted), start, n, start, last, n, start, last, start)
			starts = append(starts, start, n)
		}
		if err := s.putRow(ctx, tx, `bandwidth_usage WHERE subject = ?`, []any{k.subject},
			`UPDATE bandwidth_usage SET `+set+` WHERE subject = ?`, args,
			`INSERT INTO bandwidth_usage (subject, day_start, day_bytes, week_start, week_bytes, month_start, month_bytes, noted, noted_from) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0)`,
			append([]any{k.subject}, starts...)); err != nil {
			return err
		}
	}
	return nil
}

// NoteBandwidth records how full, in percent, the data limit of u is, and
// reports whether nobody else did since u was read.
func (s *Store) NoteBandwidth(ctx context.Context, u BandwidthUse, percent int64) (bool, error) {
	res, err := s.exec(ctx, s.db, `UPDATE bandwidth_usage SET noted = ?, noted_from = ? WHERE subject = ? AND noted = ? AND noted_from = ?`,
		percent, u.Start, u.Subject, u.noted.Noted, u.noted.NotedFrom)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ResetBandwidth lets the count of what the subject moved begin anew. It
// returns what it was.
func (s *Store) ResetBandwidth(ctx context.Context, subject string) (Moved, error) {
	var was Moved
	err := s.retryTx(ctx, func(tx *sql.Tx) error {
		m, err := s.moved(ctx, tx, now()/86400, `WHERE subject = ?`, subject)
		if err != nil {
			return err
		}
		was = m[subject]
		return s.forgetBandwidth(ctx, tx, subject)
	})
	return was, err
}

func (s *Store) forgetBandwidth(ctx context.Context, tx *sql.Tx, subject string) error {
	_, err := s.exec(ctx, tx, `DELETE FROM bandwidth_usage WHERE subject = ?`, subject)
	return err
}
