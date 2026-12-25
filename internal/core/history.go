package core

import (
	"context"
	"maps"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// The history (see store/history.go) is made from the statistics that the
// main server reads from its interface and that the workers report: every
// historyTick they are compared with the ones before, and every historySave
// what happened is written.

const (
	historyTick = 10 * time.Second
	historySave = time.Minute
	// historyGap is how long a client can be gone and still continue its
	// connection when it is back at the same address, as a phone that
	// sleeps is.
	historyGap = 15 * time.Minute
	// historyLive is how old the last sign of a client that is connected
	// can be in the database: it is written every historySave, and its
	// handshakes are up to wg.ConnectedWindow apart.
	historyLive = wg.ConnectedWindow + 2*historySave
	// maxNewConnections is how many connections of a client to a location
	// are kept apart each day. Whoever has its key can change its address
	// with every packet; beyond this they are one, without an address.
	maxNewConnections = 100
	// maxMoved bounds what a client can have moved between two readings,
	// more than any interface carries: a worker reports its own counters,
	// and their sums must stay in range.
	maxMoved = 1 << 40
)

// Live reports whether the connection c of the history goes on at time now.
func Live(c *store.Connection, now time.Time) bool {
	return now.Sub(time.Unix(c.LastSeen, 0)) < historyLive
}

// place is a client at a location.
type place struct{ client, location string }

// connKey is what tells the connections of the clients apart.
type connKey struct {
	place
	owner, address string
}

type usageKey struct {
	place
	owner string
	day   int64
}

type openConn struct {
	store.Connection
	saved, changed bool
}

// historian makes the history. Its state is what was seen since it was
// last saved, and what is needed to go on after that.
type historian struct {
	mu   sync.Mutex
	host string // the name of this server
	historyState
	// removed are the last statistics of peers that are gone, by location,
	// until they are counted.
	removed map[string][]wg.PeerStat
	// gone are clients that were given to someone else and then deleted, as
	// they were last, by ID: a worker may still tell what they moved.
	gone map[string]goneClient
	// stale says that a client has another owner, or key, than in clients.
	stale atomic.Bool
}

type goneClient struct {
	*store.Client
	since time.Time
}

type historyState struct {
	days    int  // for how long it is kept, as of the last tick; 0: off
	loaded  bool // the state continues what is in the database
	cleared bool // the database holds no history
	saved   time.Time

	clients  map[string]*store.Client // by public key
	handover string                   // store.Handovers as of clients
	counters map[place]*store.Activity
	changed  map[place]bool       // counters to save
	read     map[string]time.Time // when the counters of each location are from
	began    time.Time            // when those of the others were read from the database
	from     time.Time            // when the history in the database was saved before; zero: not known
	handed   map[place]int64      // when a client was first seen to have another owner than when it was last connected
	open     map[connKey]*openConn
	usage    map[usageKey]*store.Usage
	started  map[place]int // connections on startDay
	startDay int64
	watched  map[string]int64 // the last day on which each location is known to be watched
	mark     int64            // of the last batch
	unsure   bool             // whether that was saved is not known
}

func (h *historian) reset() {
	h.historyState = historyState{
		counters: map[place]*store.Activity{}, changed: map[place]bool{}, handed: map[place]int64{}, open: map[connKey]*openConn{},
		usage: map[usageKey]*store.Usage{}, read: map[string]time.Time{}, started: map[place]int{}, watched: map[string]int64{}, mark: h.mark,
	}
}

// clock tells whether the time of day can be relied on: with one that is ahead
// for a moment, what is moved then would count for a day to come, and what was
// moved before for days that are over.
type clock struct {
	wall time.Time     // the time when it was right last,
	up   time.Duration // and for how long the program ran then
	odd  bool
	from time.Duration // when it was not right first
}

const (
	clockJump   = 10 * time.Minute // what a clock does not gain or lose by itself
	clockSettle = 5 * time.Minute  // after that it is right: it was set, or the host was asleep
)

// right reports whether wall is the time, up after the program started.
func (c *clock) right(wall time.Time, up time.Duration) bool {
	if gained := wall.Sub(c.wall) - (up - c.up); c.wall.IsZero() || gained.Abs() <= clockJump || c.odd && up-c.from >= clockSettle {
		*c = clock{wall: wall, up: up}
		return true
	}
	if !c.odd {
		c.odd, c.from = true, up
	}
	return false
}

func (svc *Service) watchHistory(ctx context.Context) {
	t := time.NewTicker(historyTick)
	defer t.Stop()
	failing := false
	var checked time.Time
	var clock clock
	start := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now()
		if odd := clock.odd; !clock.right(now.Round(0), now.Sub(start)) {
			if !odd {
				svc.Log.Warn("the clock of this host jumped; what clients move is counted again when it is back, or in some minutes", "now", now.UTC().Format(time.RFC3339))
			}
			continue
		}
		err := svc.recordHistory(ctx, now, false)
		if err == nil && (now.Sub(checked) >= historySave || now.Before(checked)) {
			err = svc.watchBandwidth(ctx)
			checked = now
		}
		if err != nil && !failing && ctx.Err() == nil {
			svc.Log.Error("recording the history of connections failed", "err", err)
		}
		failing = err != nil
	}
}

// recordHistory compares the statistics at time now with those before, and
// writes what happened when it is due, or asked to.
func (svc *Service) recordHistory(ctx context.Context, now time.Time, save bool) error {
	h := &svc.history
	h.mu.Lock()
	defer h.mu.Unlock()
	s, err := svc.Settings(ctx)
	if err != nil {
		return err
	}
	if s.HistoryDays == 0 {
		// Off: what there is goes.
		if h.cleared {
			return nil
		}
		if err := svc.Store.ClearHistory(ctx); err != nil {
			return err
		}
		h.reset()
		h.cleared = true
		return nil
	}
	var saved historyState
	if h.unsure {
		// Before anything else is counted, also of peers that are gone:
		// their statistics are there only once.
		last, err := svc.Store.HistoryMark(ctx, h.host)
		if err != nil {
			return err
		}
		if last == h.mark {
			// It was saved after all: go on from there.
			saved, h.loaded = h.historyState, false
		} else {
			h.unsure = false
		}
	}
	if !h.loaded {
		if err := svc.loadHistory(ctx, h, now); err != nil {
			return err
		}
		if saved.unsure {
			h.began = saved.began // with the peers that came since too
			for at, a := range saved.counters {
				if h.counters[at] == nil {
					h.counters[at] = a // of a client that was deleted since
				}
			}
		}
	}
	if h.days != s.HistoryDays {
		if err := svc.Store.PurgeHistory(ctx, historyStart(now, s.HistoryDays)); err != nil {
			return err
		}
		h.days = s.HistoryDays
	}
	if err := svc.observe(ctx, h, now); err != nil {
		return err
	}
	if !save && now.Sub(h.saved) < historySave && !now.Before(h.saved) {
		return nil
	}
	return svc.saveHistory(ctx, h, now)
}

// historyStart returns since when the history is kept at time now.
func historyStart(now time.Time, days int) int64 { return now.AddDate(0, 0, -days).Unix() }

// loadHistory continues the history in the database, for example after a
// restart, or begins it.
func (svc *Service) loadHistory(ctx context.Context, h *historian, now time.Time) error {
	if err := svc.Store.BeginHistory(ctx, now.Unix()); err != nil {
		return err
	}
	activity, err := svc.Store.ClientActivity(ctx)
	if err != nil {
		return err
	}
	open, err := svc.Store.OpenConnections(ctx, now.Add(-historyGap).Unix())
	if err != nil {
		return err
	}
	day := now.Unix() / 86400
	started, err := svc.Store.StartedConnections(ctx, day*86400)
	if err != nil {
		return err
	}
	mark, err := svc.Store.HistorySaved(ctx)
	if err != nil {
		return err
	}
	if h.host == "" {
		h.host, _ = os.Hostname()
	}
	h.reset()
	h.loaded, h.began, h.saved, h.startDay = true, now, now, day
	if mark > 0 {
		h.from = time.Unix(0, mark)
	}
	for at, n := range started {
		h.started[place{at[0], at[1]}] = n
	}
	for _, a := range activity {
		h.count(a)
	}
	for _, c := range open {
		k := connKey{place{c.ClientID, c.LocationID}, c.OwnerID, c.Address}
		if h.open[k] == nil { // the first is the latest
			h.open[k] = &openConn{Connection: *c, saved: true}
		}
	}
	return nil
}

// count goes on from the counters a of the database.
func (h *historian) count(a store.Activity) {
	if a.LocationID == store.MainLocation && a.Server != "" && a.Server != h.host {
		a.RxBytes = -1 // of another server's interface: this one's are not known
	}
	h.counters[place{a.ClientID, a.LocationID}] = &a
}

// countAgain reads the counters of workers again that were not in contact
// for a while: they may have reported to another server, which counted.
func (svc *Service) countAgain(ctx context.Context, h *historian, read map[string]time.Time) error {
	back := map[string]bool{}
	for loc, at := range read {
		last, ok := h.read[loc]
		if !ok {
			last = h.began
		}
		if loc != store.MainLocation && at.Sub(last) > historySave {
			back[loc] = true
		}
	}
	if len(back) == 0 {
		return nil
	}
	activity, err := svc.Store.ClientActivity(ctx)
	if err != nil {
		return err
	}
	for _, a := range activity {
		if back[a.LocationID] && !h.changed[place{a.ClientID, a.LocationID}] {
			h.count(a)
		}
	}
	return nil
}

const (
	// handoverSlack is how long the time between two readings can be in which
	// a client got another owner, for what it moved to count for the last one.
	handoverSlack = time.Minute
	// sessionEnds is for how long a device can move something after its last
	// handshake, with some more for clocks that differ.
	sessionEnds = 5 * time.Minute
)

// ownerOf returns the owner that counts for what the reading st of the client c
// says more than the one of the location before, of which last is what is known
// of c: "" when that cannot be told. given is when c was given to its owner (0:
// what st tells is only ever of that one), read when the reading was taken.
func (h *historian) ownerOf(c *store.Client, loc string, last *store.Activity, given int64, st wg.PeerStat, read time.Time) string {
	was := c.OwnerID
	if last != nil && last.LastSeen > 0 {
		was = last.OwnerID
	}
	before := h.readBefore(loc)
	switch {
	case given == 0:
	case before.IsZero() || given >= before.Unix() || read.Before(before): // or the clock was set back
		// The first reading since. It is mostly from before, but nobody knows
		// how much of it is whose when the last one was long ago, as after the
		// worker had no contact for a while.
		if read.Sub(before) > handoverSlack {
			return ""
		}
		return was
	case st.LatestHandshake.Unix() <= given && read.Sub(time.Unix(given, 0)) <= sessionEnds:
		// Until the device made a new handshake, as one in use does every few
		// minutes, this can be of what its last owner's did.
		return was
	}
	return c.OwnerID
}

// readBefore returns when the counters of a location were read before now:
// zero, if that is not known.
func (h *historian) readBefore(loc string) time.Time {
	if last := h.read[loc]; !last.IsZero() {
		return last
	}
	return h.from
}

// movedOn returns the day that what a location's counters say more at time
// now counts for: the one of the reading before, so that a day, or a month,
// does not begin with what was moved while nobody counted.
func (h *historian) movedOn(loc string, now time.Time) int64 {
	day := now.Unix() / 86400
	last := h.readBefore(loc)
	if last.IsZero() {
		return day
	}
	return min(day, last.Unix()/86400)
}

// observe takes in the statistics at time now.
func (svc *Service) observe(ctx context.Context, h *historian, now time.Time) error {
	stats := map[string]map[string]wg.PeerStat{}
	read := map[string]time.Time{}
	fresh := h.clients != nil
	for loc, c := range svc.collectors() {
		if at, err := c.Healthy(); err == nil && !at.IsZero() {
			read[loc] = at
		}
		peers, removed := c.Take()
		stats[loc] = peers
		if len(removed) > 0 {
			if h.removed == nil {
				h.removed = map[string][]wg.PeerStat{}
			}
			h.removed[loc] = append(h.removed[loc], removed...)
			fresh = false // whether their clients are still there
		}
		for pub := range stats[loc] {
			if h.clients[pub] == nil {
				fresh = false
			}
		}
	}
	// The clients are read anew at each save, when there is a new one, and
	// when one was given to someone else, also by another server.
	handover, err := svc.Store.Handovers(ctx)
	if err != nil {
		return err
	}
	if stale := h.stale.Swap(false); stale || !fresh || handover != h.handover {
		if err := svc.loadClients(ctx, h); err != nil {
			h.stale.Store(true)
			return err
		}
		h.handover = handover
	}
	if err := svc.countAgain(ctx, h, read); err != nil {
		return err
	}
	day := now.Unix() / 86400
	if day != h.startDay {
		h.started, h.startDay = map[place]int{}, day
	}
	// The removed peers first: what is there now began after them.
	h.countRemoved(svc.servedTo, read, now)
	for loc, peers := range stats {
		when, ok := read[loc]
		if !ok {
			when = now
		}
		moved := h.movedOn(loc, now)
		for pub, st := range peers {
			if c := h.clients[pub]; c != nil {
				h.observe(c, loc, st, reading{when, now, moved, c.HandedAt})
			}
		}
	}
	maps.Copy(h.read, read)
	for k, c := range h.open {
		if c.saved && !c.changed && now.Sub(time.Unix(c.LastSeen, 0)) > historyGap {
			delete(h.open, k)
		}
	}
	return nil
}

// countRemoved counts what removed peers moved after their statistics were read
// before: servedTo returns the client that had the key at a location, read is
// when each location was read.
func (h *historian) countRemoved(servedTo func(loc, public string) *store.Client, read map[string]time.Time, now time.Time) {
	there := map[string]*store.Client{}
	if len(h.removed) > 0 {
		for _, c := range h.clients {
			there[c.ID] = c
		}
	}
	for loc, list := range h.removed {
		day := h.movedOn(loc, now)
		when, ok := read[loc]
		if !ok {
			when = now
		}
		for _, st := range list {
			c := servedTo(loc, st.PublicKey)
			if c == nil {
				if c = h.clients[st.PublicKey]; c == nil {
					continue // it was removed long ago, or by another run
				}
			}
			// With the owner it has now, not when the location was given it.
			at, is := place{c.ID, loc}, there[c.ID]
			if is == nil {
				if g, ok := h.gone[c.ID]; ok {
					c = g.Client
				}
				// Of a client that was deleted only its owner's count is left.
				rx, tx := h.movedSince(c, h.counters[at], st)
				h.use(usageKey{place{"", loc}, h.ownerOf(c, loc, h.counters[at], c.OwnedFrom, st, when), day}, rx, tx)
				delete(h.counters, at)
				delete(h.changed, at)
				continue
			}
			given := is.HandedAt
			if is.PublicKey != st.PublicKey {
				given = is.OwnedFrom // HandedAt is of the key it has now
			}
			h.observe(is, loc, st, reading{when, now, day, given})
			if a := h.counters[at]; a.RxBytes != 0 || a.TxBytes != 0 {
				a.RxBytes, a.TxBytes, h.changed[at] = 0, 0, true
			}
		}
	}
	h.removed = nil
}

// movedSince returns what the reading st of the client c says more than the one
// before, last.
func (h *historian) movedSince(c *store.Client, last *store.Activity, st wg.PeerStat) (rx, tx int64) {
	switch {
	case last == nil || last.RxBytes < 0:
		// Nothing is known of what it moved until now: count from here,
		// unless it was added since, for this client: its key can have been
		// another one's.
		another := st.PublicKey == c.PublicKey && c.HandedAt > c.OwnedFrom && st.Added.Unix() < c.HandedAt
		if another || !st.Added.After(h.began) {
			return 0, 0
		}
		fallthrough
	case st.RxBytes < last.RxBytes || st.TxBytes < last.TxBytes:
		return moved(0, st.RxBytes), moved(0, st.TxBytes)
	}
	return moved(last.RxBytes, st.RxBytes), moved(last.TxBytes, st.TxBytes)
}

// use counts what was moved for k.
func (h *historian) use(k usageKey, rx, tx int64) {
	if rx <= 0 && tx <= 0 {
		return
	}
	u := h.usage[k]
	if u == nil {
		u = &store.Usage{ClientID: k.client, OwnerID: k.owner, LocationID: k.location, Day: k.day}
		h.usage[k] = u
	}
	u.RxBytes, u.TxBytes = wg.AddBytes(u.RxBytes, rx), wg.AddBytes(u.TxBytes, tx)
}

func (svc *Service) loadClients(ctx context.Context, h *historian) error {
	clients, err := svc.Store.ListClients(ctx, storeAll)
	if err != nil {
		return err
	}
	last := h.clients
	h.clients = make(map[string]*store.Client, len(clients))
	there := make(map[string]bool, len(clients))
	for _, c := range clients {
		h.clients[c.PublicKey], there[c.ID] = c, true
	}
	now := time.Now()
	maps.DeleteFunc(h.gone, func(_ string, c goneClient) bool { return now.Sub(c.since) > servedLong })
	for _, c := range last {
		if !there[c.ID] && c.OwnedFrom > 0 {
			if h.gone == nil {
				h.gone = map[string]goneClient{}
			}
			h.gone[c.ID] = goneClient{c, now}
		}
	}
	return nil
}

// moved returns what was moved from the counter reading last to cur. A
// reading that is lower means that the counters began anew.
func moved(last, cur int64) int64 {
	if cur < last {
		last = 0
	}
	return min(max(cur-last, 0), maxMoved)
}

// reading is what is known of when a client's statistics are from.
type reading struct {
	taken, now time.Time
	day        int64 // for which what was moved since the one before counts
	given      int64 // see ownerOf
}

// observe takes in the reading st of the client c at location loc.
func (h *historian) observe(c *store.Client, loc string, st wg.PeerStat, r reading) {
	at, now := place{c.ID, loc}, r.now
	st.RxBytes, st.TxBytes = max(st.RxBytes, 0), max(st.TxBytes, 0)
	last := h.counters[at]
	rx, tx := h.movedSince(c, last, st)
	owner := h.ownerOf(c, loc, last, r.given, st, r.taken) // of what this reading tells
	if last == nil {
		last = &store.Activity{ClientID: c.ID, LocationID: loc}
		if loc == store.MainLocation {
			last.Server = h.host
		}
		h.counters[at], h.changed[at] = last, true
	}
	if last.RxBytes != st.RxBytes || last.TxBytes != st.TxBytes {
		last.RxBytes, last.TxBytes = st.RxBytes, st.TxBytes
		if loc == store.MainLocation {
			last.Server = h.host
		}
		h.changed[at] = true
	}
	switch {
	case owner != c.OwnerID || last.LastSeen > 0 && last.OwnerID != c.OwnerID:
		if h.handed[at] == 0 {
			h.handed[at] = now.Unix()
		}
	case last.LastSeen > 0:
		delete(h.handed, at)
	}
	h.use(usageKey{at, owner, r.day}, rx, tx)
	// It was there at its last handshake, or now if it moved something. A
	// worker's clock may be ahead.
	seen := min(st.LatestHandshake.Unix(), now.Unix())
	if !wg.IsConnected(st, now) {
		// It may have come and gone while this service did not run, or the
		// worker had no contact: then only that is known.
		if _, handed := h.handed[at]; !handed && seen > max(last.LastSeen, c.HandedAt) {
			last.LastSeen, last.OwnerID = seen, c.OwnerID
			h.changed[at] = true
		}
		return
	}
	begin := seen
	if rx == 0 && seen <= c.HandedAt {
		return // what it did last was before it was its owner's
	}
	if since, ok := h.handed[at]; ok {
		// Its handshake and its address can be those of its last owner. They
		// are its present one's once it sent something.
		if owner != c.OwnerID || rx == 0 {
			return
		}
		begin = max(begin, since)
		delete(h.handed, at)
	}
	if rx > 0 || tx > 0 {
		seen = now.Unix()
	}
	if seen > last.LastSeen || last.OwnerID != c.OwnerID { // also when the clock was set back
		last.LastSeen, last.OwnerID = seen, c.OwnerID
		h.changed[at] = true
	}

	address, network := endpointAddress(st.Endpoint)
	k := connKey{at, c.OwnerID, address}
	// One that is not saved yet goes on, however long ago it was: the
	// database cannot be reached.
	over := func(conn *openConn) bool {
		return conn == nil || (conn.saved && !conn.changed && seen-conn.LastSeen > int64(historyGap/time.Second))
	}
	conn := h.open[k]
	if over(conn) && h.started[at] >= maxNewConnections {
		k.address, network = "", ""
		conn = h.open[k]
	}
	if over(conn) {
		for o, other := range h.open {
			if o.place == at && other.LastSeen >= begin {
				begin = now.Unix() // it was at another address until just now
			}
		}
		h.started[at]++
		conn = &openConn{Connection: store.Connection{ClientID: c.ID, OwnerID: c.OwnerID, LocationID: loc,
			Address: k.address, Network: network, StartedAt: begin}}
		h.open[k] = conn
	}
	conn.changed = conn.changed || rx > 0 || tx > 0 || seen > conn.LastSeen
	conn.LastSeen = max(conn.LastSeen, conn.StartedAt, seen)
	conn.RxBytes, conn.TxBytes = wg.AddBytes(conn.RxBytes, rx), wg.AddBytes(conn.TxBytes, tx)
}

// endpointAddress returns the address of a peer's endpoint and the network
// that new ones are told apart by: its /24 or, for IPv6, its /48.
func endpointAddress(endpoint string) (address, network string) {
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil {
		return "", ""
	}
	a := ap.Addr().Unmap().WithZone("")
	bits := 48
	if a.Is4() {
		bits = 24
	}
	return a.String(), netip.PrefixFrom(a, bits).Masked().String()
}

// saveHistory writes what happened since the last time. When that fails it
// is kept for the next.
func (svc *Service) saveHistory(ctx context.Context, h *historian, now time.Time) error {
	h.mark = max(h.mark+1, now.UnixNano())
	b := &store.HistoryBatch{Mark: h.mark, Server: h.host}
	var conns []*openConn
	for _, c := range h.open {
		switch {
		case !c.saved:
			b.New = append(b.New, &c.Connection)
		case c.changed:
			b.Connections = append(b.Connections, &c.Connection)
		default:
			continue
		}
		conns = append(conns, c)
	}
	for _, u := range h.usage {
		b.Usage = append(b.Usage, *u)
	}
	for at := range h.changed {
		b.Activity = append(b.Activity, *h.counters[at])
	}
	if len(conns)+len(b.Usage)+len(b.Activity) > 0 {
		if err := svc.Store.SaveHistory(ctx, b); err != nil {
			h.unsure = true
			return err
		}
	}
	for _, c := range conns {
		c.saved, c.changed = true, false
	}
	h.usage, h.changed, h.saved = map[usageKey]*store.Usage{}, map[place]bool{}, now
	if err := svc.saveWatched(ctx, h, now); err != nil {
		return err
	}
	return svc.loadClients(ctx, h)
}

// purgeHistory deletes what is older than the settings s say.
func (svc *Service) purgeHistory(ctx context.Context, s *Settings, now time.Time) {
	if s.HistoryDays == 0 {
		return // recordHistory deletes it
	}
	if err := svc.Store.PurgeHistory(ctx, historyStart(now, s.HistoryDays)); err != nil {
		svc.Log.Error("purging the history of connections failed", "err", err)
	}
}

// LastConnected returns when each client in scope was last connected, as far
// as the history knows, and since when it is kept (0: it is not).
func (svc *Service) LastConnected(ctx context.Context, scope store.ClientScope) (map[string]int64, int64, error) {
	began, err := svc.Store.HistoryBegan(ctx)
	if err != nil || began == 0 {
		return nil, 0, err
	}
	last, err := svc.Store.LastSeen(ctx, scope)
	if err != nil {
		return nil, 0, err
	}
	return last, began, nil
}

// UnusedSince returns since when a client was not connected, as far as is
// known, given the results of LastConnected; 0: that is not known.
// Within scope a client can be known only since it was given to its owner.
func UnusedSince(c *store.Client, scope store.ClientScope, last map[string]int64, began int64) int64 {
	if began == 0 {
		return 0
	}
	since := max(last[c.ID], c.CreatedAt, began)
	if scope.OnlyAsOwner(c) {
		since = max(since, c.HandedAt)
	}
	return since
}
