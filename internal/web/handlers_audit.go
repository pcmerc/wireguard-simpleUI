package web

import (
	"context"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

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
	{"signin", "audit.topic_signin", []string{"login.", "logout", "reauth.", "password.", "2fa.", "passkey.", "profile."}},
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
	// FromTZ and ToTZ are the browser's offsets from UTC in minutes where
	// From begins and To ends; they differ across a clock change.
	FromTZ, ToTZ int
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
	vals := url.Values{}
	set := func(k, val string) {
		if val != "" {
			vals.Set(k, val)
		}
	}
	set("q", v.Q)
	set("topic", v.Topic)
	// The days are the browser's, both included.
	day := func(name string, add int) (string, int, int64) {
		t, err := time.Parse(time.DateOnly, r.FormValue(name))
		if err != nil || t.Year() < 2000 || t.Year() > 2200 {
			return "", 0, 0
		}
		tz, _ := strconv.Atoi(r.FormValue(name + "_tz"))
		if tz < -840 || tz > 840 {
			tz = 0
		}
		set(name, t.Format(time.DateOnly))
		if tz != 0 {
			set(name+"_tz", strconv.Itoa(tz))
		}
		return t.Format(time.DateOnly), tz, t.AddDate(0, 0, add).Add(time.Duration(tz) * time.Minute).UnixNano()
	}
	v.From, v.FromTZ, f.From = day("from", 0)
	v.To, v.ToTZ, f.To = day("to", 1)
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
	// auditExportTime bounds a whole export: enough for any log over a slow
	// line, where other requests have detachedTimeout.
	auditExportTime = 2 * time.Hour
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
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), auditExportTime)
	defer cancel()
	sender := s.senderCheck(r.WithContext(ctx))
	err := s.svc.Store.EachAudit(ctx, f, auditExportPage, func(page []*store.AuditEntry) error {
		if !sender.ok() {
			return errors.New("the sender was signed out or their account changed")
		}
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
		s.log.Error("exporting the audit log failed", "err", err)
		breakOff(w, r)
	}
}

// breakOff ends an answer that was sent in part so that the browser reports
// a failed download, rather than keeping a file that looks complete.
func breakOff(w http.ResponseWriter, r *http.Request) {
	// The end of an HTTP/1.0 answer is the end of its connection, which
	// must then not be a regular one. nginx speaks HTTP/1.0 to a server
	// behind it unless it is told otherwise.
	if !r.ProtoAtLeast(1, 1) {
		if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
			if t, ok := c.(*tls.Conn); ok {
				c = t.NetConn()
			}
			if t, ok := c.(interface{ SetLinger(int) error }); ok {
				_ = t.SetLinger(0)
			}
			_ = c.Close()
			return
		}
	}
	panic(http.ErrAbortHandler)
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
// name of their choice in the audit log, and spreadsheets run a cell that
// begins like a formula. A cell can begin within s: many languages separate
// cells by semicolons, for which the quotes around a value with commas mean
// nothing, and then a line break ends the row as well.
func csvText(s string) string {
	var b strings.Builder
	begins := true
	for _, c := range s {
		switch {
		case c == ';' || c == '\u2028' || c == '\u2029' || unicode.IsControl(c):
			begins = true
		case unicode.IsSpace(c) || c == '\ufeff' || c == '"':
			// The cell may still begin after it.
		case begins:
			// Also the full-width forms that some take for the same.
			if strings.ContainsRune("=+-@|%＝＋－＠", c) {
				b.WriteByte('\'')
			}
			begins = false
		}
		b.WriteRune(c)
	}
	return b.String()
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
