package web

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pcmerc/wireguard-simpleui/internal/auditfwd"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// auditTopic groups the actions of the audit log for its filter.
type auditTopic struct {
	ID      string
	Label   string   // translation key
	Actions []string // how the actions begin
}

// auditTopics cover every action (see TestAuditTopicsCoverActions).
var auditTopics = []auditTopic{
	{"signin", "audit.topic_signin", []string{"login.", "reauth.", "password.", "2fa.", "passkey.", "profile."}},
	{"users", "nav.users", []string{"user.", "users."}},
	{"clients", "nav.clients", []string{"client.", "clients.", "otl."}},
	{"groups", "nav.groups", []string{"group.", "resource."}},
	{"locations", "nav.locations", []string{"location."}},
	{"settings", "nav.settings", []string{"settings."}},
	{"backup", "nav.backup", []string{"backup."}},
	{"audit", "nav.audit", []string{"audit."}},
}

// auditView is what the audit page shows, and the filter it was asked for.
type auditView struct {
	Entries            []*store.AuditEntry
	Total, Page, Pages int
	Q, Topic, From, To string
	Topics             []auditTopic
	// Query is the filter as a query string, for the links to other pages.
	Query template.URL
	// TZ is the browser's offset from UTC in minutes, by which From and To
	// were read.
	TZ int
	// Forward is the state of the forwarding, or nil when it is off.
	Forward *auditfwd.Status
}

// auditFilter reads the filter from the query or the form. A topic or date
// that is not valid selects nothing less than all: it is dropped, also from
// what the page shows.
func auditFilter(r *http.Request) (store.AuditFilter, *auditView) {
	v := &auditView{Topics: auditTopics}
	q := strings.TrimSpace(r.FormValue("q"))
	if len(q) > 100 {
		q = strings.ToValidUTF8(q[:100], "")
	}
	f := store.AuditFilter{Query: q}
	v.Q = q
	if i := slices.IndexFunc(auditTopics, func(t auditTopic) bool { return t.ID == r.FormValue("topic") }); i >= 0 {
		v.Topic, f.Actions = auditTopics[i].ID, auditTopics[i].Actions
	}
	v.TZ, _ = strconv.Atoi(r.FormValue("tz_offset"))
	if v.TZ < -840 || v.TZ > 840 {
		v.TZ = 0
	}
	// The days are the browser's, both included.
	day := func(name string, add int) (string, int64) {
		t, err := time.Parse(time.DateOnly, r.FormValue(name))
		if err != nil || t.Year() < 2000 || t.Year() > 2200 {
			return "", 0
		}
		return t.Format(time.DateOnly), t.AddDate(0, 0, add).Add(time.Duration(v.TZ) * time.Minute).UnixNano()
	}
	v.From, f.From = day("from", 0)
	v.To, f.To = day("to", 1)
	vals := url.Values{}
	for k, s := range map[string]string{"q": v.Q, "topic": v.Topic, "from": v.From, "to": v.To} {
		if s != "" {
			vals.Set(k, s)
		}
	}
	if (v.From != "" || v.To != "") && v.TZ != 0 {
		vals.Set("tz_offset", strconv.Itoa(v.TZ))
	}
	v.Query = template.URL(vals.Encode()) //nolint:gosec // percent-encoded
	return f, v
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	f, v := auditFilter(r)
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	const per = 50
	v.Page = min(max(page, 1), 1<<24)
	var err error
	if v.Entries, v.Total, err = s.svc.Store.ListAudit(r.Context(), f, per, (v.Page-1)*per); err != nil {
		s.serverError(w, r, err)
		return
	}
	v.Pages = max(1, (v.Total+per-1)/per)
	if s.svc.Forward != nil {
		st := s.svc.Forward.Status()
		v.Forward = &st
	}
	s.render(w, r, http.StatusOK, "audit", &Page{Title: "audit.title", Active: "audit", Wide: true, Data: v})
}

const (
	auditExportsPerHour = 20
	auditExportPage     = 500
	// auditExportWrite bounds sending one page of an export: a reader that
	// takes longer is cut off.
	auditExportWrite = 30 * time.Second
)

// handleAuditExport sends every entry the filter selects as CSV or JSON.
func (s *Server) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	f, v := auditFilter(r)
	format := r.PostFormValue("format")
	if format != "csv" && format != "json" {
		s.errorPage(w, r, http.StatusBadRequest, "error.bad_request")
		return
	}
	// It hands out a copy of who did what from where, all at once.
	if !s.requireRecentAuth(w, r, "/audit?"+string(v.Query)) {
		return
	}
	if !s.auditDL.Allow(getRC(r).user.ID) {
		s.errorPage(w, r, http.StatusTooManyRequests, "login.err_rate_limited")
		return
	}
	now := time.Now()
	details := format
	if v.Query != "" {
		details += ", filter " + string(v.Query)
	}
	if !s.auditSecret(w, r, "audit.exported", "", details) {
		return
	}
	// Entries written while it runs, its own included, are not in it.
	if at := now.UnixNano(); f.To == 0 || f.To > at {
		f.To = at
	}
	h := w.Header()
	h.Set("Content-Disposition", `attachment; filename="wireguard-simpleui-audit-`+now.UTC().Format("20060102-150405")+"."+format+`"`)
	h.Set("Cache-Control", "no-store")
	write, end := auditCSV(w), func() error { return nil }
	h.Set("Content-Type", "text/csv; charset=utf-8")
	if format == "json" {
		h.Set("Content-Type", "application/json; charset=utf-8")
		write, end = auditJSON(w)
	}
	rc := http.NewResponseController(w)
	err := s.svc.Store.EachAudit(r.Context(), f, auditExportPage, func(page []*store.AuditEntry) error {
		// The server's own limit on the whole answer would cut long ones.
		_ = rc.SetWriteDeadline(time.Now().Add(auditExportWrite))
		if err := write(page); err != nil {
			return err
		}
		return rc.Flush()
	})
	if err == nil {
		err = write(nil)
	}
	if err == nil {
		err = end()
	}
	if err != nil {
		// Ends the connection, so that the browser reports a failed
		// download rather than keeping a file that looks complete.
		s.log.Error("exporting the audit log failed", "err", err)
		panic(http.ErrAbortHandler)
	}
}

// auditCSV returns a writer of entries as CSV with a header line.
func auditCSV(w http.ResponseWriter) func([]*store.AuditEntry) error {
	c := csv.NewWriter(w)
	started := false
	return func(page []*store.AuditEntry) error {
		if !started {
			started = true
			_ = c.Write([]string{"time", "actor", "actor_id", "action", "target", "details", "ip", "id"})
		}
		for _, a := range page {
			e := auditfwd.EntryOf(a)
			_ = c.Write([]string{e.Time, csvText(e.Actor), csvText(e.ActorID), csvText(e.Action), csvText(e.Target), csvText(e.Details), csvText(e.IP), csvText(e.ID)})
		}
		c.Flush()
		return c.Error()
	}
}

// csvText returns s so that a spreadsheet shows it as text: anyone can put a
// name of their choice in the audit log, and spreadsheets run what begins
// like a formula.
func csvText(s string) string {
	// Also after white space, and in the full-width forms some of them take
	// for the same characters.
	c, _ := utf8.DecodeRuneInString(strings.TrimLeftFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) || r == '\ufeff' }))
	if strings.ContainsRune("=+-@|%＝＋－＠", c) {
		return "'" + s
	}
	return s
}

// auditJSON returns a writer of entries as one JSON array, and its end.
func auditJSON(w http.ResponseWriter) (write func([]*store.AuditEntry) error, end func() error) {
	started := false
	write = func(page []*store.AuditEntry) error {
		var b []byte
		if !started {
			b = append(b, '[')
		}
		for i, a := range page {
			if started || i > 0 {
				b = append(b, ',')
			}
			e, err := json.Marshal(auditfwd.EntryOf(a))
			if err != nil {
				return err
			}
			b = append(append(b, '\n'), e...)
		}
		started = true
		_, err := w.Write(b)
		return err
	}
	return write, func() error {
		_, err := fmt.Fprint(w, "\n]\n")
		return err
	}
}
