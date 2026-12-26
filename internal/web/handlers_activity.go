package web

import (
	"cmp"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// The activity page shows the history (see store/history.go) of the clients
// that the user may view. Of a client they see only because they own it,
// they see what happened since it is theirs.

// connectionRow is a connection as the pages show it.
type connectionRow struct {
	*store.Connection
	Live     bool
	Location string // its name; "" for the main server's default
	Seconds  int64
}

type usageRow struct {
	ID, Name, OwnerName string
	Rx, Tx, Total       int64
	Last                int64 // last connected; 0: not since the history began
	Left                int   // days until it is disabled for it; -1: it will not be
}

type activityView struct {
	Days        int   // for how long the history is kept; 0: it is off
	Began       int64 // since when it is kept
	Tab         string
	Distributed bool

	// Connections
	Rows               []connectionRow
	Total, Page, Pages int
	Q, From, To        string
	FromTZ, ToTZ       int
	NewOnly            bool
	Client             *store.Client // only those of this client
	Query              template.URL

	// Usage and unused clients
	Month        string
	Months       []string
	MonthFrom    string // its first day that is kept; "": all are
	Usage        []usageRow
	SumRx, SumTx int64
	UnusedDays   int
	Auto         bool // unused clients are disabled, after AutoDays
	AutoDays     int
	Unused       []usageRow
}

// unusedDays are the choices for how long a client was not used.
var unusedDays = []int{30, 60, 90, 180}

// Choices returns unusedDays, up to what the history can say.
func (v *activityView) Choices() []int {
	return slices.DeleteFunc(slices.Clone(unusedDays), func(d int) bool { return d > unusedDays[0] && d > v.Days })
}

// dayFilter reads the date name of a filter, a day in the browser's time
// zone, whose offset is in name_tz: the day, the offset and the time at which
// it begins, or add days later. What is valid is also set in vals. An invalid
// date selects nothing less than all.
func dayFilter(r *http.Request, vals url.Values, name string, add int) (string, int, time.Time) {
	t, err := time.Parse(time.DateOnly, r.FormValue(name))
	if err != nil || t.Year() < 2000 || t.Year() > 2200 {
		return "", 0, time.Time{}
	}
	tz, _ := strconv.Atoi(r.FormValue(name + "_tz"))
	if tz < -840 || tz > 840 {
		tz = 0
	}
	day := t.Format(time.DateOnly)
	vals.Set(name, day)
	if tz != 0 {
		vals.Set(name+"_tz", strconv.Itoa(tz))
	}
	return day, tz, t.AddDate(0, 0, add).Add(time.Duration(tz) * time.Minute)
}

func unixOf(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	ctx := r.Context()
	st, err := s.svc.Settings(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	q := r.URL.Query()
	v := &activityView{Days: st.HistoryDays, Tab: q.Get("tab"), Distributed: s.svc.Distributed()}
	f := store.HistoryFilter{Scope: rc.subject.Scope()}
	now := time.Now()
	switch {
	case v.Days == 0:
		v.Tab = ""
	case v.Tab == "usage":
		err = s.activityUsage(r, v, f, now)
	case v.Tab == "unused":
		err = s.activityUnused(r, v, now)
	default:
		v.Tab = "connections"
		if id := q.Get("client"); id != "" {
			c, ok := s.clientByID(w, r, rbac.ClientsView, id)
			if !ok {
				return
			}
			v.Client, f.ClientID = c, c.ID
		}
		err = s.activityConnections(r, v, f, now)
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "activity", &Page{Title: "activity.title", Active: "activity", Data: v})
}

func (s *Server) activityConnections(r *http.Request, v *activityView, f store.HistoryFilter, now time.Time) error {
	vals := url.Values{}
	v.Q = strings.TrimSpace(r.FormValue("q"))
	if len(v.Q) > 100 {
		v.Q = strings.ToValidUTF8(v.Q[:100], "")
	}
	for k, val := range map[string]string{"q": v.Q, "client": f.ClientID} {
		if val != "" {
			vals.Set(k, val)
		}
	}
	if v.NewOnly = r.FormValue("new") == "1"; v.NewOnly {
		vals.Set("new", "1")
	}
	var from, to time.Time
	v.From, v.FromTZ, from = dayFilter(r, vals, "from", 0)
	v.To, v.ToTZ, to = dayFilter(r, vals, "to", 1)
	v.Query = template.URL(vals.Encode()) //nolint:gosec // percent-encoded
	f.Query, f.NewOnly, f.From, f.To = v.Q, v.NewOnly, unixOf(from), unixOf(to)

	const per = 50
	page, _ := strconv.Atoi(r.FormValue("page"))
	v.Page = min(max(page, 1), 1<<24)
	conns, total, err := s.svc.Store.ListConnections(r.Context(), f, per, (v.Page-1)*per)
	if err != nil {
		return err
	}
	v.Total, v.Pages = total, max(1, (total+per-1)/per)
	v.Rows, err = s.connectionRows(r, conns, now)
	return err
}

func (s *Server) connectionRows(r *http.Request, conns []*store.Connection, now time.Time) ([]connectionRow, error) {
	names := map[string]string{}
	if len(conns) > 0 && s.svc.Distributed() {
		locs, err := s.svc.Locations(r.Context())
		if err != nil {
			return nil, err
		}
		for _, l := range locs {
			names[l.ID] = l.Name
		}
	}
	var out []connectionRow
	for _, c := range conns {
		name, ok := names[c.LocationID]
		if !ok && c.LocationID != store.MainLocation {
			name = "—" // deleted
		}
		out = append(out, connectionRow{Connection: c, Live: core.Live(c, now), Location: name, Seconds: max(0, c.LastSeen-c.StartedAt)})
	}
	return out, nil
}

// monthDays returns the first and the last day of the month of t, in days
// since 1970 (UTC).
func monthDays(t time.Time) (first, last int64) {
	t = time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
	return t.Unix() / 86400, t.AddDate(0, 1, 0).Unix()/86400 - 1
}

// keptFrom returns the first day that is kept of a month that begins on first,
// when the history is kept for days; "" when all of it is.
func keptFrom(first int64, now time.Time, days int) string {
	if kept := now.UTC().AddDate(0, 0, -days); kept.Unix()/86400 > first {
		return kept.Format(time.DateOnly)
	}
	return ""
}

func (s *Server) activityUsage(r *http.Request, v *activityView, f store.HistoryFilter, now time.Time) error {
	ctx := r.Context()
	now = now.UTC()
	v.Month = now.Format("2006-01")
	oldest, _ := monthDays(now.AddDate(0, 0, -v.Days))
	for m := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC); m.Unix()/86400 >= oldest; m = m.AddDate(0, -1, 0) {
		name := m.Format("2006-01")
		v.Months = append(v.Months, name)
		if r.FormValue("month") == name {
			v.Month = name
		}
	}
	month, err := time.Parse("2006-01", v.Month)
	if err != nil {
		return err
	}
	first, last := monthDays(month)
	v.MonthFrom = keptFrom(first, now, v.Days)
	usage, err := s.svc.Store.ListUsage(ctx, f, store.UsageByClient, first, last)
	if err != nil {
		return err
	}
	clients, err := s.svc.Store.ListClients(ctx, f.Scope)
	if err != nil {
		return err
	}
	seen, _, err := s.svc.LastConnected(ctx, getRC(r).subject.Scope())
	if err != nil {
		return err
	}
	byID := map[string]*store.Client{}
	for _, c := range clients {
		byID[c.ID] = c
	}
	_, owners, _ := s.nameMaps(r)
	for _, u := range usage {
		c := byID[u.ClientID]
		if c == nil {
			continue // created or moved between the queries
		}
		v.Usage = append(v.Usage, usageRow{ID: c.ID, Name: c.Name, OwnerName: owners[c.OwnerID],
			Rx: u.RxBytes, Tx: u.TxBytes, Total: wg.AddBytes(u.RxBytes, u.TxBytes), Last: seen[c.ID]})
		v.SumRx, v.SumTx = wg.AddBytes(v.SumRx, u.RxBytes), wg.AddBytes(v.SumTx, u.TxBytes)
	}
	slices.SortFunc(v.Usage, func(a, b usageRow) int {
		return cmp.Or(cmp.Compare(b.Total, a.Total), strings.Compare(a.Name, b.Name), strings.Compare(a.ID, b.ID))
	})
	return nil
}

func (s *Server) activityUnused(r *http.Request, v *activityView, now time.Time) error {
	ctx := r.Context()
	v.UnusedDays = unusedDays[0]
	if d, _ := strconv.Atoi(r.FormValue("days")); slices.Contains(v.Choices(), d) {
		v.UnusedDays = d
	}
	clients, err := s.svc.Store.ListClients(ctx, getRC(r).subject.Scope())
	if err != nil {
		return err
	}
	seen, began, err := s.svc.LastConnected(ctx, getRC(r).subject.Scope())
	if err != nil {
		return err
	}
	v.Began = began
	_, owners, _ := s.nameMaps(r)
	st := s.settings(r)
	if st == nil {
		return errors.New("the settings cannot be read")
	}
	soon, err := s.svc.UnusedClients(ctx, st, now)
	if err != nil {
		return err
	}
	if v.Auto = soon != nil; v.Auto {
		v.AutoDays = st.UnusedDays
	}
	before := now.AddDate(0, 0, -v.UnusedDays).Unix()
	for _, c := range clients {
		if since := core.UnusedSince(c, getRC(r).subject.Scope(), seen, began); c.Enabled && since > 0 && since <= before {
			row := usageRow{ID: c.ID, Name: c.Name, OwnerName: owners[c.OwnerID], Last: seen[c.ID], Left: -1}
			if u, ok := soon[c.ID]; ok {
				row.Left = u.Left
			}
			v.Unused = append(v.Unused, row)
		}
	}
	slices.SortStableFunc(v.Unused, func(a, b usageRow) int { return cmp.Compare(a.Last, b.Last) })
	return nil
}

// clientHistory is the history on a client's page.
type clientHistory struct {
	Days      int
	Rows      []connectionRow
	Total     int
	Rx, Tx    int64  // this month
	MonthFrom string // see activityView
	Last      int64
	Began     int64
	Location  bool // show where
}

const clientHistoryRows = 5

// historyOf returns the history of the client c for its page, or nil when
// none is kept.
func (s *Server) historyOf(r *http.Request, c *store.Client, days int) (*clientHistory, error) {
	if days == 0 {
		return nil, nil
	}
	ctx, now := r.Context(), time.Now()
	f := store.HistoryFilter{Scope: getRC(r).subject.Scope(), ClientID: c.ID}
	h := &clientHistory{Days: days, Location: s.svc.Distributed()}
	conns, total, err := s.svc.Store.ListConnections(ctx, f, clientHistoryRows, 0)
	if err != nil {
		return nil, err
	}
	h.Total = total
	if h.Rows, err = s.connectionRows(r, conns, now); err != nil {
		return nil, err
	}
	first, last := monthDays(now.UTC())
	h.MonthFrom = keptFrom(first, now, days)
	usage, err := s.svc.Store.ListUsage(ctx, f, store.UsageByClient, first, last)
	if err != nil {
		return nil, err
	}
	for _, u := range usage {
		h.Rx, h.Tx = u.RxBytes, u.TxBytes
	}
	seen, began, err := s.svc.LastConnected(ctx, getRC(r).subject.Scope())
	if err != nil {
		return nil, err
	}
	h.Last, h.Began = seen[c.ID], began
	return h, nil
}

const usageChartDays = 30

type usageDay struct {
	Day string `json:"d"`
	Rx  int64  `json:"rx"`
	Tx  int64  `json:"tx"`
}

// handleClientUsage returns what a client moved on each of the last days.
func (s *Server) handleClientUsage(w http.ResponseWriter, r *http.Request) {
	c, ok := s.loadClient(w, r, rbac.ClientsView)
	if !ok {
		return
	}
	to := time.Now().Unix() / 86400
	from := to - usageChartDays + 1
	usage, err := s.svc.Store.ListUsage(r.Context(), store.HistoryFilter{Scope: getRC(r).subject.Scope(), ClientID: c.ID}, store.UsageByDay, from, to)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	days := make([]usageDay, usageChartDays)
	for i := range days {
		days[i].Day = time.Unix((from+int64(i))*86400, 0).UTC().Format(time.DateOnly)
	}
	for _, u := range usage {
		days[u.Day-from].Rx, days[u.Day-from].Tx = u.RxBytes, u.TxBytes
	}
	writeJSON(w, map[string]any{"days": days})
}
