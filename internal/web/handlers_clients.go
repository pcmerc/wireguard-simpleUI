package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// clientRow is a client with runtime state for display.
type clientRow struct {
	*store.Client
	Stat      wg.PeerStat
	HasStat   bool
	NoTotals  bool // Stat's traffic is partly from before the viewer had the client
	Connected bool
	Expired   bool
	Expiring  bool // within 7 days
	GroupName string
	OwnerName string
	// Restricted: its own rules or those of its group limit what it can
	// reach.
	Restricted bool
	// GroupHours is for how long a sign-in lasts in its group (0: none
	// is needed), and SignInHours for the client itself: 0 also when it
	// is exempt. Locked: its owner has to sign in; UnlockedUntil: did.
	GroupHours    int64
	SignInHours   int64
	UnlockedUntil int64
	Locked        bool
	// OwnerOff: it is cut off, as its owner's account is disabled.
	OwnerOff bool
	// CutUntil and SlowUntil are until when it is cut off or slowed down
	// because its data or its owner's is used up; 0: it is not.
	CutUntil, SlowUntil int64
}

// NoData reports whether the client would work but for its data.
func (r clientRow) NoData() bool {
	return r.CutUntil > 0 && r.Enabled && !r.Expired && !r.OwnerOff
}

// CutOff reports whether the client would work but for its owner's account.
func (r clientRow) CutOff() bool { return r.OwnerOff && r.Enabled && !r.Expired }

type clientList struct {
	Rows                         []clientRow
	Total, Page, Pages, PerPage  int
	Q, Status, Group, Sort, Dir  string
	Groups                       []*store.Group
	CountAll, CountOn, CountConn int
	values                       url.Values
}

// Link returns the list URL with the given parameters replaced.
func (l *clientList) Link(kv ...string) string {
	v := url.Values{}
	for k, vs := range l.values {
		v[k] = vs
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			v.Del(kv[i])
		} else {
			v.Set(kv[i], kv[i+1])
		}
	}
	if v.Get("page") == "1" {
		v.Del("page")
	}
	if len(v) == 0 {
		return "/clients"
	}
	return "/clients?" + v.Encode()
}

// SortLink toggles direction for the active column.
func (l *clientList) SortLink(col string) string {
	dir := "asc"
	if l.Sort == col && l.Dir == "asc" {
		dir = "desc"
	}
	return l.Link("sort", col, "dir", dir, "page", "")
}

// SortClass returns the CSS class for a column header.
func (l *clientList) SortClass(col string) string {
	if l.Sort != col {
		return "sortable"
	}
	return "sortable sorted-" + l.Dir
}

// SortAria is the order of col in the words of aria-sort.
func (l *clientList) SortAria(col string) string {
	switch {
	case l.Sort != col:
		return "none"
	case l.Dir == "desc":
		return "descending"
	}
	return "ascending"
}

// PageLink links to page n.
func (l *clientList) PageLink(n int) string { return l.Link("page", strconv.Itoa(n)) }

// SortGet and PageGet are SortLink and PageLink without the filters: the
// browser adds them as they are then (clients.html).
func (l *clientList) SortGet(col string) string { return withoutFilters(l.SortLink(col)) }
func (l *clientList) PageGet(n int) string      { return withoutFilters(l.PageLink(n)) }

func withoutFilters(link string) string {
	path, query, _ := strings.Cut(link, "?")
	v, _ := url.ParseQuery(query) // as Link wrote it
	for _, k := range []string{"q", "status", "group", "per_page"} {
		v.Del(k)
	}
	return path + "?" + v.Encode()
}

// PageNumbers returns a compact list of page numbers (0 = ellipsis).
func (l *clientList) PageNumbers() []int {
	var out []int
	for i := 1; i <= l.Pages; i++ {
		if i == 1 || i == l.Pages || (i >= l.Page-2 && i <= l.Page+2) {
			out = append(out, i)
		} else if len(out) > 0 && out[len(out)-1] != 0 {
			out = append(out, 0)
		}
	}
	return out
}

func (s *Server) nameMaps(r *http.Request) (map[string]string, map[string]string, []*store.Group) {
	ctx := r.Context()
	groups, _ := s.svc.Store.ListGroups(ctx)
	gm := map[string]string{}
	for _, g := range groups {
		gm[g.ID] = g.Name
	}
	um := map[string]string{}
	if users, err := s.svc.Store.ListUsers(ctx); err == nil {
		for _, u := range users {
			um[u.ID] = u.Username
		}
	}
	return gm, um, groups
}

// shownFrom returns since when the viewer may see what the client c did: when
// it is in their scope only as its owner's, from when it was given to them (0:
// always).
func shownFrom(r *http.Request, c *store.Client) int64 {
	if getRC(r).subject.Scope().OnlyAsOwner(c) {
		return c.HandedAt
	}
	return 0
}

// statSince returns what st tells of the time after from (0: all of it): not
// the traffic, which is counted since before; noTotals says that.
func statSince(st wg.PeerStat, from int64) (_ wg.PeerStat, noTotals bool) {
	if from == 0 {
		return st, false
	}
	st.RxBytes, st.TxBytes = 0, 0
	if st.LatestHandshake.Unix() <= from {
		st.LatestHandshake, st.Endpoint = time.Time{}, ""
	}
	return st, true
}

func (s *Server) rows(r *http.Request, clients []*store.Client) []clientRow {
	gm, um, _ := s.nameMaps(r)
	stats := s.svc.PeerStats()
	access := s.access(r)
	now := time.Now()
	out := make([]clientRow, 0, len(clients))
	for _, c := range clients {
		row := clientRow{Client: c, GroupName: gm[c.GroupID], OwnerName: um[c.OwnerID],
			Restricted: c.FilterEnabled || restricts(access, c.GroupID)}
		if access != nil {
			row.GroupHours, row.SignInHours = access.SignIn[access.PolicyGroup(c.GroupID)], access.SignInHours(c)
			row.UnlockedUntil, row.Locked = access.UnlockedUntil(c, now), access.Locked(c, now)
			row.OwnerOff = access.OwnerOff(c)
			row.CutUntil, row.SlowUntil = dataUntil(access, c)
		}
		row.Stat, row.HasStat = stats[c.PublicKey]
		row.Stat, row.NoTotals = statSince(row.Stat, shownFrom(r, c))
		row.HasStat = row.HasStat && !(row.NoTotals && row.Stat.LatestHandshake.IsZero())
		row.Connected = row.HasStat && c.Enabled && wg.IsConnected(row.Stat, now)
		row.Expired = c.Expired(now)
		row.Expiring = !row.Expired && c.ExpiresAt > 0 && time.Unix(c.ExpiresAt, 0).Sub(now) < 7*24*time.Hour
		out = append(out, row)
	}
	return out
}

func (s *Server) buildClientList(r *http.Request) (*clientList, error) {
	rc := getRC(r)
	q := r.URL.Query()
	l := &clientList{
		Q:      strings.TrimSpace(q.Get("q")),
		Status: q.Get("status"),
		Group:  q.Get("group"),
		Sort:   q.Get("sort"),
		Dir:    q.Get("dir"),
		values: url.Values{},
	}
	if len(l.Q) > 100 {
		l.Q = strings.ToValidUTF8(l.Q[:100], "")
	}
	if !slices.Contains([]string{"enabled", "disabled", "connected", "offline", "locked", "owner_off", "data_used", "expired", "expiring"}, l.Status) {
		l.Status = ""
	}
	if !slices.Contains([]string{"name", "address", "status", "rx", "tx", "handshake", "created", "expires"}, l.Sort) {
		l.Sort = "name"
	}
	if l.Dir != "desc" {
		l.Dir = "asc"
	}
	l.PerPage, _ = strconv.Atoi(q.Get("per_page"))
	if !slices.Contains([]int{10, 25, 50, 100}, l.PerPage) {
		l.PerPage = 25
	}
	for k, v := range map[string]string{"q": l.Q, "status": l.Status, "group": l.Group, "sort": l.Sort, "dir": l.Dir} {
		if v != "" && !(k == "sort" && v == "name") && !(k == "dir" && v == "asc") {
			l.values.Set(k, v)
		}
	}
	if l.PerPage != 25 {
		l.values.Set("per_page", strconv.Itoa(l.PerPage))
	}

	clients, err := s.svc.Store.ListClients(r.Context(), rc.subject.Scope())
	if err != nil {
		return nil, err
	}
	all := s.rows(r, clients)
	_, _, groups := s.nameMaps(r)
	for _, g := range groups {
		if rc.subject.IsAdmin() || rc.subject.InGroup(g.ID) {
			l.Groups = append(l.Groups, g)
		}
	}
	l.CountAll = len(all)
	needle := strings.ToLower(l.Q)
	var rows []clientRow
	for _, row := range all {
		if row.Enabled {
			l.CountOn++
		}
		if row.Connected {
			l.CountConn++
		}
		if needle != "" && !matches(row, needle) {
			continue
		}
		if l.Group != "" && row.GroupID != l.Group {
			continue
		}
		switch l.Status {
		case "enabled":
			if !row.Enabled {
				continue
			}
		case "disabled":
			if row.Enabled {
				continue
			}
		case "connected":
			if !row.Connected {
				continue
			}
		case "offline":
			if row.Connected {
				continue
			}
		case "locked":
			if !row.Locked || !row.Enabled || row.Expired {
				continue
			}
		case "owner_off":
			if !row.CutOff() {
				continue
			}
		case "data_used":
			if !row.NoData() && !(row.SlowUntil > 0 && row.Enabled && !row.Expired) {
				continue
			}
		case "expired":
			if !row.Expired {
				continue
			}
		case "expiring":
			if !row.Expiring {
				continue
			}
		}
		rows = append(rows, row)
	}
	sortRows(rows, l.Sort, l.Dir == "desc")
	l.Total = len(rows)
	l.Pages = max(1, int(math.Ceil(float64(l.Total)/float64(l.PerPage))))
	l.Page, _ = strconv.Atoi(q.Get("page"))
	l.Page = min(max(l.Page, 1), l.Pages)
	start := (l.Page - 1) * l.PerPage
	end := min(start+l.PerPage, l.Total)
	if start < end {
		l.Rows = rows[start:end]
	}
	return l, nil
}

func matches(row clientRow, needle string) bool {
	hay := []string{row.Name, row.Email, row.Notes, row.PublicKey, row.GroupName, row.OwnerName, row.Stat.Endpoint}
	hay = append(hay, row.Addresses...)
	hay = append(hay, row.RoutedIPs...)
	for _, h := range hay {
		if strings.Contains(strings.ToLower(h), needle) {
			return true
		}
	}
	return false
}

func sortRows(rows []clientRow, by string, desc bool) {
	less := func(a, b clientRow) bool {
		switch by {
		case "address":
			return firstAddr(a) < firstAddr(b)
		case "status":
			return statusRank(a) < statusRank(b)
		case "rx":
			return a.Stat.RxBytes < b.Stat.RxBytes
		case "tx":
			return a.Stat.TxBytes < b.Stat.TxBytes
		case "handshake":
			return a.Stat.LatestHandshake.Before(b.Stat.LatestHandshake)
		case "created":
			return a.CreatedAt < b.CreatedAt
		case "expires":
			ea, eb := a.ExpiresAt, b.ExpiresAt
			if ea == 0 {
				ea = math.MaxInt64
			}
			if eb == 0 {
				eb = math.MaxInt64
			}
			return ea < eb
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if desc {
			return less(rows[j], rows[i])
		}
		return less(rows[i], rows[j])
	})
}

func firstAddr(r clientRow) string {
	for _, a := range r.Addresses {
		if p, err := wg.ParsePrefix(a); err == nil && p.Addr().Is4() {
			return fmt.Sprintf("%08x", p.Addr().As4())
		}
	}
	if len(r.Addresses) > 0 {
		return "z" + r.Addresses[0]
	}
	return "zz"
}

func statusRank(r clientRow) int {
	switch {
	case r.Connected:
		return 0
	case r.Enabled && !r.Expired && !r.OwnerOff && r.CutUntil == 0:
		return 1
	case r.Expired:
		return 2
	}
	return 3
}

func (s *Server) handleClients(w http.ResponseWriter, r *http.Request) {
	l, err := s.buildClientList(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p := &Page{Title: "clients.title", Active: "clients", Data: l}
	if r.Header.Get("HX-Request") == "true" && r.Header.Get("HX-Target") == "client-table" {
		p.Partial = "client_table"
	}
	s.render(w, r, http.StatusOK, "clients", p)
}

// loadClient fetches a client and enforces object scope. On failure it
// writes a 404 (never revealing that an out-of-scope client exists).
func (s *Server) loadClient(w http.ResponseWriter, r *http.Request, perm rbac.Permission) (*store.Client, bool) {
	return s.clientByID(w, r, perm, r.PathValue("id"))
}

func (s *Server) clientByID(w http.ResponseWriter, r *http.Request, perm rbac.Permission, id string) (*store.Client, bool) {
	c, err := s.svc.Store.GetClient(r.Context(), id)
	if err != nil || !getRC(r).subject.CanOnClient(perm, c) {
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.serverError(w, r, err)
			return nil, false
		}
		if err == nil && getRC(r).subject.CanSeeClient(c) {
			s.forbidden(w, r)
			return nil, false
		}
		s.notFound(w, r)
		return nil, false
	}
	return c, true
}

type clientDetail struct {
	Row        clientRow
	OTLCount   int
	NewLink    string
	NewLinkExp int64
	// NewLinkIsPath marks NewLink as a path that the browser completes with
	// its own origin (no base_url configured).
	NewLinkIsPath bool
	NewLinkSetup  bool // the device makes its own key with it
	NeedsSetup    bool // every link is one that lets the device do so
	CanEdit       bool
	CanDelete     bool
	CanSecrets    bool
	CanState      bool
	CanNetwork    bool
	Settings      core.Settings
	ServerKey     string
	Amnezia       bool
	MailReady     bool
	CanEmail      bool
	Reach         *core.Reach
	Mine          bool // the client is the user's own
	UnlockURL     string
	// Distributed lists the client's locations with its state at each.
	Distributed bool
	// NotHere: distributed mode is off, and the client may not use this server.
	NotHere   bool
	Locations []clientLocationRow
	// History is nil when none is kept.
	History *clientHistory
	// UnusedAfter is after how many days without a connection the client is
	// disabled (0: never), and Unused how close it is (nil: unknown).
	UnusedAfter int
	Unused      *core.Unused
	Bandwidth   []bandwidthRow
	// NoRoute are the client's networks that this server makes no route to.
	NoRoute []string
}

// UnusedSoon reports whether the client is about to be disabled.
func (d *clientDetail) UnusedSoon() bool {
	return d.Unused != nil && d.Unused.Noted > 0
}

// clientLocationRow is one location of a client on its detail page.
type clientLocationRow struct {
	core.LocationInfo
	Stat      wg.PeerStat
	HasStat   bool
	NoTotals  bool // as in clientRow
	Connected bool
}

// Daily caps on one-time link emails, so the server cannot be used to send
// bulk mail through the organisation's sender.
const (
	linkEmailsPerDay    = 50
	linkEmailsPerDayAll = 500
)

// canEmailClient reports whether the signed-in user may email c's one-time
// link to c's address. Operators and administrators may; self-service users
// may only send to their own confirmed address, so they cannot make the
// server mail arbitrary recipients.
func (s *Server) canEmailClient(rc *reqCtx, c *store.Client) bool {
	if c.Email == "" {
		return false
	}
	if rc.subject.CanOnClient(rbac.ClientsState, c) {
		return true
	}
	return rc.user.EmailVerified && mail.SameAddress(c.Email, rc.user.Email)
}

func (s *Server) clientDetailPage(w http.ResponseWriter, r *http.Request, c *store.Client, status int, p *Page) {
	rc := getRC(r)
	st, err := s.svc.Settings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d, _ := p.Data.(*clientDetail)
	if d == nil {
		d = &clientDetail{}
	}
	d.Row = s.rows(r, []*store.Client{c})[0]
	d.Bandwidth = s.clientBandwidth(r, p, s.access(r), d.Row)
	d.OTLCount, _ = s.svc.Store.CountActiveOneTimeLinks(r.Context(), c.ID, time.Now().Unix())
	d.CanEdit = rc.subject.CanOnClient(rbac.ClientsEdit, c)
	d.CanDelete = rc.subject.CanOnClient(rbac.ClientsDelete, c)
	d.CanSecrets = rc.subject.CanOnClient(rbac.ClientsSecrets, c)
	d.CanState = rc.subject.CanOnClient(rbac.ClientsState, c)
	d.CanNetwork = rc.subject.CanOnClient(rbac.ClientsNetwork, c)
	d.Mine, d.UnlockURL = c.OwnerID != "" && c.OwnerID == rc.user.ID, s.unlockURL()
	d.Settings, d.NoRoute = st, s.svc.WithoutRoute(&st, c)
	if d.Reach, err = s.svc.ClientReach(r.Context(), c); err != nil {
		s.serverError(w, r, err)
		return
	}
	if d.History, err = s.historyOf(r, c, st.HistoryDays); err != nil {
		s.serverError(w, r, err)
		return
	}
	if st.HistoryDays > 0 {
		d.UnusedAfter = st.UnusedDays
	}
	if d.UnusedAfter > 0 && c.Enabled {
		all, err := s.svc.UnusedClients(r.Context(), &st, time.Now())
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if u, ok := all[c.ID]; ok {
			d.Unused = &u
		}
	}
	d.ServerKey, _ = s.svc.ServerPublicKey(r.Context())
	d.Amnezia = s.cfg.WireGuard.Implementation == "amneziawg"
	d.MailReady, d.NeedsSetup = s.svc.MailReady(r.Context()), st.NeedsSetup(c)
	d.CanEmail = s.canEmailClient(rc, c)
	locs, err := s.svc.ClientLocations(r.Context(), c)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d.NotHere = !s.svc.Distributed() && len(locs) == 0
	if d.Distributed = s.svc.Distributed(); d.Distributed {
		stats := map[string]wg.PeerStat{}
		for _, st := range s.svc.PeerStatsAt(c.PublicKey) {
			stats[st.Location] = st.Stat
		}
		now := time.Now()
		for _, li := range locs {
			row := clientLocationRow{LocationInfo: li}
			row.Stat, row.HasStat = stats[li.ID]
			row.Stat, row.NoTotals = statSince(row.Stat, shownFrom(r, c))
			row.HasStat = row.HasStat && !(row.NoTotals && row.Stat.LatestHandshake.IsZero())
			row.Connected = row.HasStat && c.Enabled && wg.IsConnected(row.Stat, now)
			d.Locations = append(d.Locations, row)
		}
	}
	p.Title, p.Active, p.Data = "client.title", "clients", d
	s.render(w, r, status, "client_detail", p)
}

func (s *Server) handleClientDetail(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadClient(w, r, rbac.ClientsView)
	if !ok {
		return
	}
	s.clientDetailPage(w, r, c, http.StatusOK, &Page{})
}

// ---- create / edit ----

type clientForm struct {
	IsNew      bool
	ID         string
	In         core.ClientInput
	Expires    string // RFC 3339 (UTC) for the datetime picker
	KeyMode    string
	PublicKey  string
	PSK        bool
	Groups     []groupChoice
	Users      []*store.User
	CanState   bool
	CanNetwork bool
	CanExempt  bool // may serve the client without its owner's sign-in
	// GroupGone and OwnerGone: the one that the form was sent with is no
	// longer a choice. It stays chosen, and refused, until another one is
	// picked: a select without it would silently offer the first, "none".
	GroupGone, OwnerGone bool
	Settings             core.Settings
	Quota                int64
	Used                 int64
	// Locations are offered on a main server to those who may change a
	// client's network; LocationIDs are ticked. AllLocations: the client
	// is not narrowed, and follows its group.
	Locations    []core.LocationInfo
	LocationIDs  []string
	AllLocations bool
	// Version is store.ClientVersion of the client as the form shows it
	// (edits only): the save is refused when the client changed since.
	Version string
	// narrowed is the client's narrowing the version was made with.
	narrowed     []string
	haveNarrowed bool
}

// ExpiresLocal returns the UTC value for <input type=datetime-local>.
func (f *clientForm) ExpiresLocal() string {
	if f.In.ExpiresAt == 0 {
		return ""
	}
	return time.Unix(f.In.ExpiresAt, 0).UTC().Format("2006-01-02T15:04")
}

// formPerms tells what the sender may set on the form of the client c, or of
// a new one (nil).
func formPerms(r *http.Request, c *store.Client) func(rbac.Permission) bool {
	sub := getRC(r).subject
	if c == nil {
		return sub.Can
	}
	return func(p rbac.Permission) bool { return sub.CanOnClient(p, c) }
}

// formOptions fills in what the form of the client c, or of a new one (nil),
// offers. What cannot be read is an error: a form without it would take it off
// the client when it is saved.
func (s *Server) formOptions(r *http.Request, f *clientForm, c *store.Client) error {
	rc := getRC(r)
	ctx := r.Context()
	can := formPerms(r, c)
	f.CanState = can(rbac.ClientsState)
	f.CanNetwork = can(rbac.ClientsNetwork)
	f.CanExempt = can(rbac.ResourcesManage)
	var err error
	if f.Settings, err = s.svc.Settings(ctx); err != nil {
		return err
	}
	if f.CanNetwork && s.svc.Distributed() {
		var narrowed []string // of the client as it is stored
		if f.haveNarrowed {
			narrowed = f.narrowed
		} else if c != nil {
			if narrowed, err = s.svc.Store.ClientLocationIDs(ctx, c.ID); err != nil {
				return err
			}
		}
		all, err := s.svc.Locations(ctx)
		if err != nil {
			return err
		}
		for _, l := range all {
			// Operators are offered those of their groups, and the ones that
			// the client has.
			if rc.subject.IsAdmin() || slices.ContainsFunc(l.Groups, rc.subject.InGroup) || slices.Contains(narrowed, l.ID) {
				f.Locations = append(f.Locations, l)
			}
		}
		ids := f.In.Locations
		if !f.In.SetLocations {
			ids = narrowed
		}
		f.LocationIDs, f.AllLocations = ids, len(ids) == 0
		if r.Method == http.MethodPost && r.PostFormValue("locations_shown") == "1" {
			// Shown again after an error: as it was sent.
			f.LocationIDs, f.AllLocations = r.PostForm["locations"], r.PostFormValue("locations_all") == "on"
		}
		if f.AllLocations && len(f.LocationIDs) == 0 { // every location of its group
			for _, l := range f.Locations {
				f.LocationIDs = append(f.LocationIDs, l.ID)
			}
		}
	}
	if !f.CanState {
		return nil
	}
	groups, err := s.svc.Store.ListGroups(ctx)
	if err != nil {
		return err
	}
	access := s.access(r)
	for _, g := range groups {
		if rc.subject.CanAssignGroup(g.ID) {
			f.Groups = append(f.Groups, groupChoice{g.ID, g.Name, restricts(access, g.ID)})
		}
	}
	users, err := s.svc.Store.ListUsers(ctx)
	if err != nil {
		return err
	}
	for _, u := range users {
		ug, err := s.svc.Store.UserGroupIDs(ctx, u.ID)
		if err != nil {
			return err
		}
		// The owner that the client has stays one of the choices, also when
		// they may not give it to them. Not one that the form was sent with:
		// that would tell whose the ID is.
		if rc.subject.CanAssignOwner(u.ID, ug) || c != nil && u.ID == c.OwnerID {
			f.Users = append(f.Users, u)
		}
	}
	f.GroupGone = f.In.GroupID != "" && !slices.ContainsFunc(f.Groups, func(g groupChoice) bool { return g.ID == f.In.GroupID })
	f.OwnerGone = f.In.OwnerID != "" && !slices.ContainsFunc(f.Users, func(u *store.User) bool { return u.ID == f.In.OwnerID })
	return nil
}

func (s *Server) quota(r *http.Request) (limit, used int64, err error) {
	rc := getRC(r)
	if rc.subject.Role != rbac.RoleUser {
		return -1, 0, nil
	}
	ctx := r.Context()
	var gq []int64
	for _, id := range rc.subject.GroupIDs {
		g, err := s.svc.Store.GetGroup(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue // deleted meanwhile
		} else if err != nil {
			return 0, 0, err
		}
		gq = append(gq, g.ClientQuota)
	}
	st, err := s.svc.Settings(ctx)
	if err != nil {
		return 0, 0, err
	}
	limit = rbac.EffectiveQuota(rc.user.ClientQuota, gq, st.DefaultUserQuota)
	used, err = s.svc.Store.CountClientsOwnedBy(ctx, rc.user.ID)
	return limit, used, err
}

// clientFormPage shows the form f of the client c, or of a new one (nil).
func (s *Server) clientFormPage(w http.ResponseWriter, r *http.Request, status int, f *clientForm, c *store.Client, errs []string) {
	err := s.formOptions(r, f, c)
	if err == nil && f.IsNew {
		f.Quota, f.Used, err = s.quota(r)
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	title := "client.edit"
	if f.IsNew {
		title = "client.new"
		if status == http.StatusOK { // as it is offered first
			if f.Settings.DeviceKeysOnly {
				f.KeyMode = "setup"
			}
			if getRC(r).subject.Role == rbac.RoleOperator && len(f.Groups) > 0 {
				f.In.GroupID = f.Groups[0].ID
			}
		}
	}
	s.render(w, r, status, "client_form", &Page{Title: title, Active: "clients", Data: f, Errors: errs})
}

func (s *Server) handleClientNew(w http.ResponseWriter, r *http.Request) {
	s.clientFormPage(w, r, http.StatusOK, &clientForm{IsNew: true, KeyMode: "generate", PSK: true, In: core.ClientInput{Enabled: true, Keepalive: -1}}, nil, nil)
}

// splitList splits a comma, semicolon or newline separated list and trims
// each entry. Forms show lists joined with ", ", so the space after each
// separator must not be kept.
func splitList(v string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == ';' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func splitLines(v string) []string {
	var out []string
	for _, l := range strings.Split(v, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// parseExpiry reads the datetime-local value plus the browser's timezone
// offset at that date.
func parseExpiry(r *http.Request) (int64, error) {
	v := strings.TrimSpace(r.PostFormValue("expires_at"))
	if v == "" {
		return 0, nil
	}
	t, err := time.Parse("2006-01-02T15:04", v)
	at := t.Add(time.Duration(browserOffset(r)) * time.Minute).Unix()
	if err != nil || at <= 0 { // 0 is never, and a year typed as 27 is 0027
		return 0, errors.New("expiry date is invalid")
	}
	return at, nil
}

// applyForm overlays permitted form fields onto in.
func (s *Server) applyForm(r *http.Request, in *core.ClientInput, can func(rbac.Permission) bool, errs *[]string) {
	// An error may name what the sender may see.
	in.MaySee = getRC(r).subject.CanSeeClient
	in.Name = r.PostFormValue("name")
	in.Email = r.PostFormValue("email")
	in.Notes = r.PostFormValue("notes")
	group, owner := in.GroupID, in.OwnerID
	if can(rbac.ClientsState) {
		in.Enabled = r.PostFormValue("enabled") == "on"
		if exp, err := parseExpiry(r); err != nil {
			*errs = append(*errs, err.Error()) // the form shows the date there was
		} else {
			in.ExpiresAt = exp
		}
		in.GroupID = r.PostFormValue("group_id")
		in.OwnerID = r.PostFormValue("owner_id")
	}
	if can(rbac.ResourcesManage) {
		in.SignInExempt = r.PostFormValue("sign_in_exempt") == "on"
		in.KeepWithoutOwner = r.PostFormValue("keep_without_owner") == "on"
		in.KeepUnused = r.PostFormValue("keep_unused") == "on"
		in.Bandwidth = parseOwnBandwidth(r)
	} else if in.GroupID != group || in.OwnerID != owner {
		// They were allowed for the owner and the group of before.
		in.SignInExempt, in.KeepWithoutOwner, in.KeepUnused = false, false, false
	}
	if can(rbac.ClientsNetwork) {
		in.Addresses = splitList(r.PostFormValue("addresses"))
		in.AllowedIPs = splitList(r.PostFormValue("allowed_ips"))
		in.RoutedIPs = splitList(r.PostFormValue("routed_ips"))
		in.DNS = splitList(r.PostFormValue("dns"))
		in.MTU = 0
		if v := strings.TrimSpace(r.PostFormValue("mtu")); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				*errs = append(*errs, "MTU must be a number")
			}
			in.MTU = n
		}
		in.Keepalive = -1
		if v := strings.TrimSpace(r.PostFormValue("keepalive")); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				*errs = append(*errs, "keepalive must be a number")
			}
			in.Keepalive = n
		}
		in.FilterEnabled = r.PostFormValue("filter_enabled") == "on"
		in.FilterRules = splitLines(r.PostFormValue("filter_rules"))
		if s.svc.Distributed() && r.PostFormValue("locations_shown") == "1" {
			s.applyLocations(r, in, errs)
		}
	}
}

// applyLocations narrows a client to the ticked locations, or to none
// ("all locations"), so that it follows its group, locations added later
// included. Every location ticked is a narrowing too: a save never widens a
// client to locations that do not exist yet.
func (s *Server) applyLocations(r *http.Request, in *core.ClientInput, errs *[]string) {
	in.SetLocations, in.Locations = true, nil
	if r.PostFormValue("locations_all") == "on" {
		return
	}
	ticked := r.PostForm["locations"]
	if len(ticked) == 0 {
		*errs = append(*errs, "client.err_no_location")
		return
	}
	in.Locations = ticked
}

// authorizeAssignment checks group and owner changes against RBAC.
func (s *Server) authorizeAssignment(r *http.Request, in *core.ClientInput, old *store.Client, errs *[]string) {
	rc := getRC(r)
	ctx := r.Context()
	failed := func(err error) {
		s.log.Error("checking who a client is assigned to failed", "err", err)
		*errs = append(*errs, "error.internal")
	}
	if old == nil || in.GroupID != old.GroupID {
		if in.GroupID != "" {
			if _, err := s.svc.Store.GetGroup(ctx, in.GroupID); errors.Is(err, store.ErrNotFound) {
				*errs = append(*errs, "group does not exist")
				return
			} else if err != nil {
				failed(err)
				return
			}
		}
		if !rc.subject.CanAssignGroup(in.GroupID) {
			*errs = append(*errs, "you may only assign clients to your own groups")
		}
	}
	if old == nil || in.OwnerID != old.OwnerID {
		if in.OwnerID != "" {
			if _, err := s.svc.Store.GetUser(ctx, in.OwnerID); errors.Is(err, store.ErrNotFound) {
				*errs = append(*errs, "owner does not exist")
				return
			} else if err != nil {
				failed(err)
				return
			}
		}
		og, err := s.svc.Store.UserGroupIDs(ctx, in.OwnerID)
		if err != nil {
			failed(err)
			return
		}
		if !rc.subject.CanAssignOwner(in.OwnerID, og) {
			*errs = append(*errs, "you may not assign this owner")
		}
	}
}

func (s *Server) handleClientCreate(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	ctx := r.Context()
	var errs []string
	in := core.ClientInput{Enabled: true, Keepalive: -1}
	s.applyForm(r, &in, formPerms(r, nil), &errs)
	keyMode := r.PostFormValue("key_mode")
	switch keyMode {
	case "device":
		in.PublicKey = r.PostFormValue("public_key")
		if strings.TrimSpace(in.PublicKey) == "" {
			errs = append(errs, "a public key is required when the device holds its private key")
		}
	case "setup":
		in.DeviceKey = true
	default:
		keyMode = "generate"
	}
	in.PresharedKey = r.PostFormValue("psk") == "on"

	switch rc.subject.Role {
	case rbac.RoleUser:
		// Self-service: always owned by the user, enabled, no expiry.
		in.OwnerID, in.GroupID, in.Enabled, in.ExpiresAt = rc.user.ID, "", true, 0
		limit, used, err := s.quota(r)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if limit >= 0 {
			if used >= limit {
				errs = append(errs, s.tr(r, "client.quota_reached", limit))
			}
			// Counted again with the insert: requests sent at the same
			// moment all pass the count above.
			in.OwnerLimit = &limit
		}
	case rbac.RoleOperator:
		if in.GroupID == "" {
			errs = append(errs, "operators must assign clients to one of their groups")
		}
		s.authorizeAssignment(r, &in, nil, &errs)
	default:
		s.authorizeAssignment(r, &in, nil, &errs)
	}

	var c *store.Client
	if len(errs) == 0 {
		var err error
		c, err = s.svc.CreateClient(ctx, in, rc.user.ID)
		var ve *core.ValidationError
		if errors.As(err, &ve) {
			errs = append(errs, ve.Errs...)
		} else if errors.Is(err, store.ErrQuota) {
			errs = append(errs, s.tr(r, "client.quota_reached", *in.OwnerLimit))
		} else if err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	if len(errs) > 0 {
		f := &clientForm{IsNew: true, In: in, KeyMode: keyMode, PublicKey: in.PublicKey, PSK: in.PresharedKey}
		s.clientFormPage(w, r, http.StatusUnprocessableEntity, f, nil, errs)
		return
	}
	gm, um, _ := s.nameMaps(r)
	s.auditAll(r, "client.created", c.Name, createdDetails(c, "", gm, um, locationsDetail(in)))
	redirect(w, r, "/clients/"+c.ID+"?flash=flash.client_created")
}

func (s *Server) handleClientEdit(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadClient(w, r, rbac.ClientsEdit)
	if !ok {
		return
	}
	// The version is made from what the form shows: this client and this
	// narrowing.
	narrowed, err := s.svc.Store.ClientLocationIDs(r.Context(), c.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	f := &clientForm{ID: c.ID, In: core.InputFromClient(c), Version: store.ClientVersion(c, narrowed),
		narrowed: narrowed, haveNarrowed: true}
	s.clientFormPage(w, r, http.StatusOK, f, c, nil)
}

func (s *Server) handleClientUpdate(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadClient(w, r, rbac.ClientsEdit)
	if !ok {
		return
	}
	var errs []string
	in := core.InputFromClient(c)
	can := formPerms(r, c)
	s.applyForm(r, &in, can, &errs)
	if can(rbac.ClientsState) {
		s.authorizeAssignment(r, &in, c, &errs)
	}
	// A form without a version (from before an upgrade) is refused like a
	// stale one: reloading it gives one.
	in.Version = r.PostFormValue("version")
	before := core.InputFromClient(c)
	if len(errs) == 0 {
		err := s.svc.UpdateClient(r.Context(), c, in)
		var ve *core.ValidationError
		if errors.As(err, &ve) {
			errs = append(errs, ve.Errs...)
		} else if errors.Is(err, store.ErrNotFound) { // deleted meanwhile
			s.notFound(w, r)
			return
		} else if err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	if len(errs) > 0 {
		// As sent, with the version it was sent with: a refused stale
		// form stays refused until it is reloaded.
		s.clientFormPage(w, r, http.StatusUnprocessableEntity, &clientForm{ID: c.ID, In: in, Version: in.Version}, c, errs)
		return
	}
	gm, um, _ := s.nameMaps(r)
	d := clientDiff(named(before, gm, um), named(core.InputFromClient(c), gm, um), in)
	flash := "flash.client_updated"
	if in.Enabled && !c.Enabled {
		// See store.UpdatePlacedClient.
		d.text("disabled: it was cut off with the account of the owner it had")
		flash = "flash.client_updated_off"
	}
	s.auditAll(r, "client.updated", c.Name, d)
	redirect(w, r, "/clients/"+c.ID+"?flash="+flash)
}

// named returns in with the names of its group and owner instead of their IDs,
// for the audit log.
func named(in core.ClientInput, groups, users map[string]string) core.ClientInput {
	name := func(byID map[string]string, id string) string {
		if n, ok := byID[id]; ok {
			return n
		} else if id == "" {
			return ""
		}
		return "ID " + id
	}
	in.GroupID, in.OwnerID = name(groups, in.GroupID), name(users, in.OwnerID)
	return in
}

// createdDetails says what the new client c is like; how is by which way it
// was made, if not by the form, and more follows on that.
func createdDetails(c *store.Client, how string, groups, users map[string]string, more string) *auditDetails {
	in := named(core.InputFromClient(c), groups, users)
	d := &auditDetails{}
	if how != "" {
		how = " " + how
	}
	d.text(fmt.Sprintf("id=%s managed_key=%t psk=%t%s owner=%s group=%s", c.ID, c.Managed(), c.HasPSK(), how, auditText(in.OwnerID), auditText(in.GroupID)) + more)
	if c.KeyPending {
		d.text("the device makes its own key")
	}
	if c.SignInExempt {
		d.text("works without a sign-in")
	}
	if c.KeepWithoutOwner {
		d.text("works without its owner's account")
	}
	if c.KeepUnused {
		d.text("is not disabled for not being used")
	}
	if c.Bandwidth.Set {
		d.text("its own bandwidth: " + c.Bandwidth.String())
	}
	usual := in // but for what is said above, or not for the log
	usual.Email, usual.Addresses, usual.AllowedIPs, usual.RoutedIPs, usual.DNS, usual.FilterRules = "", nil, nil, nil, nil, nil
	usual.Enabled, usual.MTU, usual.Keepalive, usual.FilterEnabled, usual.ExpiresAt = true, 0, -1, false, 0
	d.values(usual, in)
	return d
}

// locationsDetail records the locations a form set, for the audit log.
func locationsDetail(in core.ClientInput) string {
	switch {
	case !in.SetLocations:
		return ""
	case len(in.Locations) == 0:
		return " locations=all"
	}
	return " locations=" + strings.Join(in.Locations, ",")
}

// clientDiff says what an update of a client changed.
func clientDiff(before, after, sent core.ClientInput) *auditDetails {
	d := &auditDetails{}
	d.fields(before, after)
	if l := strings.TrimSpace(locationsDetail(sent)); l != "" {
		d.text(l)
	}
	if d.cur == "" {
		d.text("no changes")
	}
	return d
}

func (s *Server) handleClientDelete(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadClient(w, r, rbac.ClientsDelete)
	if !ok {
		return
	}
	deleted, err := s.svc.DeleteClients(r.Context(), []*store.Client{c}, mayOn(r, rbac.ClientsDelete))
	// Recorded once it is gone, also when the interface could not be
	// synced; not when someone else deleted it meanwhile.
	if len(deleted) > 0 {
		s.audit(r, "client.deleted", c.Name, "id="+c.ID)
	}
	switch {
	case errors.Is(err, store.ErrChanged): // moved out of reach meanwhile
		redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_client_changed")
		return
	case err != nil && len(deleted) == 0:
		s.serverError(w, r, err)
		return
	case err != nil:
		s.log.Error("delete client", "err", err)
	}
	redirect(w, r, "/clients?flash=flash.client_deleted")
}

func (s *Server) setEnabled(w http.ResponseWriter, r *http.Request, enabled bool) {
	c, ok := s.loadClient(w, r, rbac.ClientsState)
	if !ok {
		return
	}
	if enabled && c.Expired(time.Now()) {
		redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_expired")
		return
	}
	changed, err := s.svc.SetClientsEnabled(r.Context(), []*store.Client{c}, enabled, mayOn(r, rbac.ClientsState))
	if len(changed) > 0 { // also when the interface could not be synced
		action := "client.disabled"
		if enabled {
			action = "client.enabled"
		}
		s.audit(r, action, c.Name, "id="+c.ID)
	}
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound): // deleted meanwhile
			s.notFound(w, r)
		case errors.Is(err, store.ErrChanged):
			redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_client_changed")
		default:
			s.serverError(w, r, err)
		}
		return
	}
	back := safeNext(r.PostFormValue("next"))
	if back == "/" {
		back = "/clients/" + c.ID
	}
	redirect(w, r, back)
}

func (s *Server) handleClientEnable(w http.ResponseWriter, r *http.Request) { s.setEnabled(w, r, true) }
func (s *Server) handleClientDisable(w http.ResponseWriter, r *http.Request) {
	s.setEnabled(w, r, false)
}

func (s *Server) handleClientsBulk(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	ctx := r.Context()
	if err := r.ParseForm(); err != nil {
		s.errorPage(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	action := r.PostFormValue("action")
	var perm rbac.Permission
	switch action {
	case "enable", "disable":
		perm = rbac.ClientsState
	case "delete":
		perm = rbac.ClientsDelete
	default:
		s.errorPage(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	if !rc.subject.Can(perm) {
		s.forbidden(w, r)
		return
	}
	ids := r.PostForm["ids"]
	if len(ids) > 1000 {
		ids = ids[:1000]
	}
	var targets []*store.Client
	for _, id := range ids {
		c, err := s.svc.Store.GetClient(ctx, id)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.serverError(w, r, err) // nothing was changed yet
			return
		}
		if err != nil || !rc.subject.CanOnClient(perm, c) {
			continue // silently skip out-of-scope ids
		}
		targets = append(targets, c)
	}
	back := "/clients"
	if ref := safeNext(r.PostFormValue("next")); strings.HasPrefix(ref, "/clients") {
		back = ref
	}
	if len(targets) == 0 {
		redirect(w, r, addFlash(back, "flash.err_nothing_selected"))
		return
	}
	// As in the imports, the sender is checked again before each client.
	sender := s.senderCheck(r)
	onClient := mayOn(r, perm)
	may := func(c *store.Client) bool { return sender.ok() && onClient(c) }
	var changed []*store.Client
	var err error
	switch action {
	case "enable":
		changed, err = s.svc.SetClientsEnabled(ctx, targets, true, may)
	case "disable":
		changed, err = s.svc.SetClientsEnabled(ctx, targets, false, may)
	case "delete":
		changed, err = s.svc.DeleteClients(ctx, targets, may)
	}
	// The clients that changed, not those that were selected: the action
	// can stop, or fail, at any of them.
	record := func(note string) {
		names := make([]string, len(changed))
		for i, c := range changed {
			names[i] = auditText(c.Name)
		}
		d := &auditDetails{}
		if note != "" {
			d.text(strings.TrimSpace(note))
		}
		d.list("clients", names)
		s.auditAll(r, "client.bulk_"+action, fmt.Sprintf("%d clients", len(changed)), d)
	}
	if sender.stopped {
		if err != nil && !errors.Is(err, store.ErrChanged) && !errors.Is(err, store.ErrNotFound) {
			s.log.Error("bulk action", "action", action, "err", err)
		}
		record(stoppedNote(sender))
		redirect(w, r, "/login")
		return
	}
	if sender.err != nil {
		err = sender.err // also when the clients left out count as changed
	}
	flash := "flash.bulk_done"
	switch {
	case errors.Is(err, store.ErrChanged) || errors.Is(err, store.ErrNotFound):
		// The others changed; the ones that changed meanwhile did not.
		flash = "flash.bulk_partly"
	case err != nil:
		s.log.Error("bulk action", "action", action, "err", err)
		flash = "flash.err_bulk_failed"
	}
	record(bulkNote(err))
	redirect(w, r, addFlash(back, flash))
}

// mayOn reports whether the request's user has perm on a client as it is
// now: a client that moved since it was loaded is changed only if so.
func mayOn(r *http.Request, perm rbac.Permission) func(*store.Client) bool {
	sub := getRC(r).subject
	return func(c *store.Client) bool { return sub.CanOnClient(perm, c) }
}

// bulkNote marks the audit entry of a bulk action that did not change every
// client.
func bulkNote(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, store.ErrChanged) || errors.Is(err, store.ErrNotFound):
		return " (clients changed meanwhile were left as they were)"
	}
	return " (failed)"
}

func addFlash(u, key string) string {
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	return u + sep + "flash=" + key
}

// ---- secrets ----

// configLocation returns the location whose config is asked for: the
// ?location= one, or else the client's first. A location the client may not
// use, or whose worker has not joined, is not found.
func (s *Server) configLocation(w http.ResponseWriter, r *http.Request, c *store.Client) (core.LocationInfo, bool) {
	ctx := r.Context()
	id := r.URL.Query().Get("location")
	if id == "" {
		locs, err := s.svc.ClientLocations(ctx, c)
		if err != nil {
			s.serverError(w, r, err)
			return core.LocationInfo{}, false
		}
		for _, l := range locs {
			if l.Ready {
				id = l.ID
				break
			}
		}
	}
	li, err := s.svc.ClientLocation(ctx, c, id)
	return li, s.found(w, r, err)
}

// locationDetail names the location of a config in the audit log.
func (s *Server) locationDetail(li core.LocationInfo) string {
	if !s.svc.Distributed() {
		return ""
	}
	if li.Main {
		return "; location=main"
	}
	return "; location=" + li.Name
}

func (s *Server) handleClientConfig(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadClient(w, r, rbac.ClientsSecrets)
	if !ok {
		return
	}
	if c.KeyPending { // no device could use it
		s.errorPage(w, r, http.StatusBadRequest, "client.key_pending_hint")
		return
	}
	kind := "config"
	if !c.Managed() {
		kind = "template"
	}
	if r.URL.Query().Get("location") == "all" {
		s.serveConfigZip(w, r, c, kind)
		return
	}
	li, ok := s.configLocation(w, r, c)
	if !ok {
		return
	}
	text, err := s.svc.ClientConfig(r.Context(), c, li.ID)
	if !s.found(w, r, err) {
		return
	}
	if r.URL.Query().Get("view") == "1" {
		if !s.auditSecret(w, r, "client.config_viewed", c.Name, kind+s.locationDetail(li)) {
			return
		}
		s.render(w, r, http.StatusOK, "client_detail", &Page{Partial: "config_view", Data: map[string]any{"Config": text, "Managed": c.Managed()}})
		return
	}
	if !s.auditSecret(w, r, "client.config_downloaded", c.Name, kind+s.locationDetail(li)) {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, core.ConfigFilenameAt(c, li)))
	_, _ = w.Write([]byte(text))
}

// serveConfigZip sends the client's configs at all its locations.
func (s *Server) serveConfigZip(w http.ResponseWriter, r *http.Request, c *store.Client, kind string) {
	configs, err := s.svc.ClientConfigs(r.Context(), c)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if len(configs) == 0 {
		s.notFound(w, r)
		return
	}
	zipped, err := zipConfigs(configs)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !s.auditSecret(w, r, "client.config_downloaded", c.Name, fmt.Sprintf("%s; locations=%d", kind, len(configs))) {
		return
	}
	writeZip(w, c, zipped)
}

func writeZip(w http.ResponseWriter, c *store.Client, zipped []byte) {
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.zip"`, strings.TrimSuffix(core.ConfigFilename(c), ".conf")))
	_, _ = w.Write(zipped)
}

// zipConfigs packs configs into a ZIP archive, one file per location.
func zipConfigs(configs []core.LocationConfig) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, lc := range configs {
		f, err := zw.CreateHeader(&zip.FileHeader{Name: lc.Filename, Method: zip.Deflate, Modified: time.Now()})
		if err != nil {
			return nil, err
		}
		if _, err := f.Write([]byte(lc.Text)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// configQR returns the QR code of a configuration. A long one gets a code
// with less redundancy; one that fits in none is an error.
func configQR(text string) ([]byte, error) {
	png, err := qrcode.Encode(text, qrcode.Medium, 512)
	if err != nil {
		png, err = qrcode.Encode(text, qrcode.Low, 768)
	}
	return png, err
}

func (s *Server) handleClientQR(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadClient(w, r, rbac.ClientsSecrets)
	if !ok {
		return
	}
	if !c.Managed() {
		s.errorPage(w, r, http.StatusBadRequest, "client.qr_unavailable")
		return
	}
	li, ok := s.configLocation(w, r, c)
	if !ok {
		return
	}
	text, err := s.svc.ClientConfig(r.Context(), c, li.ID)
	if !s.found(w, r, err) {
		return
	}
	png, err := configQR(text)
	if err != nil {
		s.errorPage(w, r, http.StatusRequestEntityTooLarge, "client.qr_too_large")
		return
	}
	action := "client.qr_viewed"
	if r.URL.Query().Get("download") == "1" {
		action = "client.qr_downloaded"
	}
	if !s.auditSecret(w, r, action, c.Name, strings.TrimPrefix(s.locationDetail(li), "; ")) {
		return
	}
	w.Header().Set("Content-Type", "image/png")
	if action == "client.qr_downloaded" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.png"`, strings.TrimSuffix(core.ConfigFilenameAt(c, li), ".conf")))
	}
	_, _ = w.Write(png)
}

func (s *Server) handleClientKeys(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadClient(w, r, rbac.ClientsSecrets)
	if !ok {
		return
	}
	newPub := ""
	switch r.PostFormValue("action") {
	case "generate": // new managed key pair (also converts device-held clients)
	case "register":
		newPub = strings.TrimSpace(r.PostFormValue("public_key"))
		if newPub == "" {
			redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_key_invalid")
			return
		}
	default:
		s.errorPage(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	err := s.svc.RotateKeys(r.Context(), c, newPub)
	if err != nil && !notApplied(err) {
		var ve *core.ValidationError
		switch {
		case errors.As(err, &ve):
			redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_key_invalid")
			return
		case errors.Is(err, core.ErrDeviceKeysOnly):
			redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_device_keys_only")
			return
		case errors.Is(err, store.ErrNotFound): // deleted meanwhile
			s.notFound(w, r)
			return
		case errors.Is(err, store.ErrChanged): // moved meanwhile: check access again
			redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_client_changed")
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "client.keys_rotated", c.Name, "managed="+strconv.FormatBool(c.Managed()))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	redirect(w, r, "/clients/"+c.ID+"?flash=flash.keys_rotated")
}

func (s *Server) handleClientPSK(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadClient(w, r, rbac.ClientsSecrets)
	if !ok {
		return
	}
	action := r.PostFormValue("action")
	if action != "set" && action != "remove" {
		s.errorPage(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	had := c.HasPSK()
	err := s.svc.SetPresharedKey(r.Context(), c, action == "set")
	if err != nil && !notApplied(err) {
		if errors.Is(err, store.ErrNotFound) { // deleted meanwhile
			s.notFound(w, r)
			return
		}
		if errors.Is(err, store.ErrChanged) { // moved meanwhile: check access again
			redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_client_changed")
			return
		}
		s.serverError(w, r, err)
		return
	}
	switch {
	case action == "remove":
		s.audit(r, "client.psk_removed", c.Name, "")
	case had:
		s.audit(r, "client.psk_rotated", c.Name, "")
	default:
		s.audit(r, "client.psk_added", c.Name, "")
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	redirect(w, r, "/clients/"+c.ID+"?flash=flash.psk_updated")
}

func (s *Server) handleClientOTL(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadClient(w, r, rbac.ClientsSecrets)
	if !ok {
		return
	}
	if r.PostFormValue("action") == "revoke" {
		// Only a revocation that took place is reported and recorded.
		if err := s.svc.Store.RevokeOneTimeLinks(r.Context(), c.ID); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "client.links_revoked", c.Name, "")
		redirect(w, r, "/clients/"+c.ID+"?flash=flash.links_revoked")
		return
	}
	setup := r.PostFormValue("setup") == "on"
	if off, err := s.ownerOff(r.Context(), c); err != nil {
		s.serverError(w, r, err)
		return
	} else if off {
		redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_link_disabled")
		return
	}
	if r.PostFormValue("action") == "email" {
		rc := getRC(r)
		if !c.Enabled || c.Expired(time.Now()) {
			redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_link_disabled")
			return
		}
		if !s.canEmailClient(rc, c) {
			s.audit(r, "client.link_email_denied", c.Name, "recipient is not the user's confirmed address")
			redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_link_own_email")
			return
		}
		if !s.mailSend.Allow("u:"+rc.user.ID) || !s.linkDaily.Allow(rc.user.ID) || !s.linkGlobal.Allow("all") {
			redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_rate_limited")
			return
		}
		if err := s.svc.SendClientLink(r.Context(), c, setup, rc.user, rc.ip, s.i18n.Resolve(rc.user.Language, r)); errors.Is(err, store.ErrTooManyLinks) {
			redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_too_many_links")
			return
		} else if errors.Is(err, store.ErrOwnerDisabled) {
			redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_link_disabled")
			return
		} else if errors.Is(err, store.ErrNotFound) { // deleted meanwhile
			s.notFound(w, r)
			return
		} else if errors.Is(err, store.ErrChanged) { // moved meanwhile: check access again
			redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_client_changed")
			return
		} else if err != nil && !errors.Is(err, core.ErrMailUnavailable) {
			s.serverError(w, r, err)
			return
		} else if err != nil {
			s.log.Warn("one-time link email not sent", "client", c.ID, "err", err)
			redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_link_not_sent")
			return
		}
		redirect(w, r, "/clients/"+c.ID+"?flash=flash.link_emailed")
		return
	}
	rc := getRC(r)
	link, err := s.svc.CreateOneTimeLink(r.Context(), c, setup, rc.user, rc.ip)
	switch {
	case errors.Is(err, store.ErrNotFound): // deleted meanwhile
		s.notFound(w, r)
		return
	case errors.Is(err, store.ErrChanged): // moved meanwhile: check access again
		redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_client_changed")
		return
	case errors.Is(err, store.ErrTooManyLinks):
		redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_too_many_links")
		return
	case errors.Is(err, store.ErrOwnerDisabled):
		redirect(w, r, "/clients/"+c.ID+"?flash=flash.err_link_disabled")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	// The link is built from base_url, never from the request's Host header.
	// Without base_url the page shows the path and the browser adds its own
	// origin (app.js), so a forged Host header can't redirect the link.
	d := &clientDetail{NewLink: s.cfg.BaseURL + "/l/" + link.Token, NewLinkExp: link.Expires.Unix(), NewLinkIsPath: s.cfg.BaseURL == "", NewLinkSetup: link.Setup}
	s.clientDetailPage(w, r, c, http.StatusOK, &Page{Data: d})
}

// ownerOff reports whether the client c is cut off because its owner's
// account is disabled: no link to it works, and none is made (see
// store.CreateOneTimeLink).
func (s *Server) ownerOff(ctx context.Context, c *store.Client) (bool, error) {
	if c.OwnerID == "" || c.KeepWithoutOwner {
		return false, nil
	}
	u, err := s.svc.Store.GetUser(ctx, c.OwnerID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil && u.Disabled, err
}

func (s *Server) handleClientStats(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadClient(w, r, rbac.ClientsView)
	if !ok {
		return
	}
	st, has := s.svc.PeerStat(c.PublicKey)
	samples := s.svc.PeerHistory(c.PublicKey)
	if samples == nil {
		samples = []wg.Sample{} // encode as [], not null
	}
	from := shownFrom(r, c)
	st, noTotals := statSince(st, from)
	if noTotals {
		samples = slices.DeleteFunc(slices.Clone(samples), func(x wg.Sample) bool { return x.T <= from*1000 })
	}
	resp := map[string]any{
		"connected": has && c.Enabled && wg.IsConnected(st, time.Now()),
		"samples":   samples,
	}
	if !noTotals {
		resp["rx"], resp["tx"] = st.RxBytes, st.TxBytes
	}
	if !st.LatestHandshake.IsZero() {
		resp["handshake"] = st.LatestHandshake.Unix()
	}
	writeJSON(w, resp)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
