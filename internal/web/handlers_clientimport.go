package web

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// clientImportColumns are the CSV columns of a client import, in the order
// of the template. Keys are always generated on the server and network
// settings come from the server defaults.
var clientImportColumns = []string{"name", "owner", "email", "group", "notes", "expires"}

type clientImportForm struct {
	MailReady  bool
	DeviceKeys bool // the settings keep private keys off the server
	Link       bool
	CSV        string
	Columns    []string
	MaxRows    int
	Results    []*clientImportRow
	Created    int
}

type clientImportRow struct {
	Line        int
	In          core.ClientInput
	OwnerName   string
	GroupName   string
	ClientID    string
	LinkEmailed bool
	Notes       []string // translated warnings
}

func (s *Server) clientImportPage(w http.ResponseWriter, r *http.Request, status int, f *clientImportForm, errs []string) {
	f.MailReady = s.svc.MailReady(r.Context())
	if st, err := s.svc.Settings(r.Context()); err == nil {
		f.DeviceKeys = st.DeviceKeysOnly
	}
	f.Columns = clientImportColumns
	f.MaxRows = importMaxRows
	s.render(w, r, status, "clients_import", &Page{Title: "clientimport.title", Active: "clients", Data: f, Errors: errs})
}

func (s *Server) handleClientsImport(w http.ResponseWriter, r *http.Request) {
	// Ask for a recent sign-in before the form is filled in, not after.
	if !s.requireRecentAuth(w, r, "/clients/import") {
		return
	}
	s.clientImportPage(w, r, http.StatusOK, &clientImportForm{}, nil)
}

func (s *Server) handleClientsImportPost(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rc := getRC(r)
	lang := s.i18n.Resolve(rc.user.Language, r)
	tr := func(key string, args ...any) string { return s.i18n.T(lang, key, args...) }

	// Every imported client is a new way into the network.
	if !s.requireRecentAuth(w, r, "/clients/import") {
		return
	}
	f := &clientImportForm{
		Link: r.PostFormValue("client_link") == "on",
		CSV:  r.PostFormValue("csv"),
	}
	var errs []string
	if f.Link && !s.svc.MailReady(ctx) {
		errs = append(errs, "user.err_mail_unavailable")
	}
	data, readErrs := importData(r, &f.CSV, tr)
	errs = append(errs, readErrs...)

	var rows []*clientImportRow
	if len(errs) == 0 {
		rows, errs = s.parseClientImport(r, data, f.Link, browserZone(r), tr)
	}
	if len(errs) > 0 {
		s.clientImportPage(w, r, http.StatusUnprocessableEntity, f, errs)
		return
	}

	// Every row is valid: create the clients. A row can still fail, for
	// example when the address pool runs out.
	//
	// The clients are applied to the interface and firewall once, after the
	// loop (and before their links are emailed), not once per client.
	//
	// Before each row and each email the sender is checked again, as in the
	// users import.
	var created []*store.Client
	var links []*clientImportRow
	sender := s.senderCheck(r)
	for _, row := range rows {
		if !sender.ok() {
			break
		}
		c, err := s.svc.CreateClientNoSync(ctx, row.In, rc.user.ID)
		var ve *core.ValidationError
		if errors.As(err, &ve) {
			row.Notes = append(row.Notes, tr("import.note_client_failed", strings.Join(ve.Errs, "; ")))
			continue
		} else if err != nil {
			s.log.Error("import: creating client failed", "line", row.Line, "err", err)
			row.Notes = append(row.Notes, tr("import.note_client_failed", tr("error.internal")))
			continue
		}
		row.ClientID = c.ID
		created = append(created, c)
		f.Created++
		s.auditAll(r, "client.created", c.Name, createdDetails(c, "import", map[string]string{c.GroupID: row.GroupName}, map[string]string{c.OwnerID: row.OwnerName}, ""))
		if f.Link {
			links = append(links, row)
		}
	}
	if len(created) > 0 {
		if err := s.svc.Sync(ctx); err != nil {
			s.log.Error("import: applying clients failed", "err", err)
		}
	}
	byID := map[string]*store.Client{}
	for _, c := range created {
		byID[c.ID] = c
	}
	for _, row := range links {
		if !sender.ok() {
			break
		}
		c := byID[row.ClientID]
		// The same daily cap as links emailed one by one protects the
		// mail server's reputation.
		if !s.linkGlobal.Allow("all") {
			row.Notes = append(row.Notes, tr("import.note_link_limit"))
			continue
		}
		if err := s.svc.SendClientLink(ctx, c, false, rc.user, rc.ip, lang); err != nil {
			s.log.Warn("import: client link not sent", "client", c.ID, "err", err)
			row.Notes = append(row.Notes, tr("import.note_link_failed"))
			continue
		}
		row.LinkEmailed = true
	}
	s.audit(r, "clients.imported", fmt.Sprintf("%d clients", f.Created), fmt.Sprintf("rows=%d links=%t", len(rows), f.Link)+stoppedNote(sender))
	if sender.stopped {
		redirect(w, r, "/login")
		return
	}
	f.Results = rows
	f.CSV = ""
	if sender.err != nil {
		s.clientImportPage(w, r, http.StatusInternalServerError, f, []string{"error.internal"})
		return
	}
	s.clientImportPage(w, r, http.StatusOK, f, nil)
}

// browserZone returns the time zone of the browser, for dates that it did not
// convert: by its name, or as it is now when this host does not know that one.
func browserZone(r *http.Request) *time.Location {
	if name := r.PostFormValue("tz_name"); name != "" && name != "Local" && len(name) <= 64 {
		if loc, err := time.LoadLocation(name); err == nil {
			return loc
		}
	}
	return time.FixedZone("", -60*browserOffset(r))
}

// browserOffset returns the minutes from the browser's time to UTC, as
// JavaScript's getTimezoneOffset gives them.
func browserOffset(r *http.Request) int {
	off, _ := strconv.Atoi(r.PostFormValue("tz_offset"))
	if off < -840 || off > 840 {
		return 0
	}
	return off
}

// parseClientImport reads and validates every row. It returns translated
// errors, one per problem, and creates nothing. tz is the offset of the
// administrator's browser from UTC, as in Date#getTimezoneOffset.
func (s *Server) parseClientImport(r *http.Request, data []byte, link bool, tz *time.Location, tr func(string, ...any) string) ([]*clientImportRow, []string) {
	ctx := r.Context()
	cr, get, errs := openImport(data, clientImportColumns, "name", "clientimport.err_no_name", "clientimport.err_empty", tr)
	if len(errs) > 0 {
		return nil, errs
	}
	failed := func(err error) ([]*clientImportRow, []string) {
		s.log.Error("checking the clients to import failed", "err", err)
		return nil, []string{"error.internal"}
	}
	groups, err := s.svc.Store.ListGroups(ctx)
	if err != nil {
		return failed(err)
	}
	existing, err := s.svc.Store.ListClients(ctx, store.ClientScope{All: true})
	if err != nil {
		return failed(err)
	}
	// Client names need not be unique, but a name that is already taken
	// most likely means the file was imported before.
	names := map[string]int{}
	for _, c := range existing {
		names[strings.ToLower(c.Name)] = 0
	}
	owners := map[string]*store.User{}
	now := time.Now()

	var rows []*clientImportRow
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			errs = append(errs, tr("import.err_csv", err.Error()))
			if len(errs) > 50 {
				break
			}
			continue
		}
		line, _ := cr.FieldPos(0)
		if strings.TrimSpace(strings.Join(rec, "")) == "" {
			continue
		}
		if len(rows) == importMaxRows {
			errs = append(errs, tr("clientimport.err_too_many", importMaxRows))
			break
		}
		row := &clientImportRow{Line: line, In: core.ClientInput{Enabled: true, Keepalive: -1}}
		bad := func(key string, args ...any) {
			errs = append(errs, tr("import.err_line", line, tr(key, args...)))
		}
		in := &row.In

		var ok bool
		if in.Name, ok = core.CleanText(get(rec, "name"), 64); !ok || in.Name == "" {
			bad("import.err_client")
		} else if prev, dup := names[strings.ToLower(in.Name)]; dup && prev > 0 {
			bad("clientimport.err_name_dup", prev)
		} else if dup {
			bad("clientimport.err_name_taken", in.Name)
		} else {
			names[strings.ToLower(in.Name)] = line
		}

		if name := core.NormalizeUsername(get(rec, "owner")); name != "" {
			u, seen := owners[name]
			// PostgreSQL gives an error for a name that nobody can have.
			if !seen && plainText(name) {
				if u, err = s.svc.Store.GetUserByUsername(ctx, name); errors.Is(err, store.ErrNotFound) {
					u = nil
				} else if err != nil {
					return failed(err)
				}
				owners[name] = u
			}
			if u == nil {
				bad("clientimport.err_owner", name)
			} else {
				in.OwnerID, row.OwnerName = u.ID, u.Username
			}
		}

		email, emailOK := core.NormalizeEmail(get(rec, "email"))
		in.Email = email
		switch {
		case !emailOK:
			bad("import.err_email")
		case in.Email == "" && link:
			bad("clientimport.err_email_required")
		}

		if name := get(rec, "group"); name != "" {
			switch i := matchGroup(groups, name); i {
			case -2:
				bad("import.err_group_ambiguous", name)
			case -1:
				bad("import.err_group", name)
			default:
				in.GroupID, row.GroupName = groups[i].ID, groups[i].Name
			}
		}

		if in.Notes, ok = core.CleanMultiline(get(rec, "notes"), 1000); !ok {
			bad("clientimport.err_notes")
		}

		if v := get(rec, "expires"); v != "" {
			// The date is in the administrator's time zone, as on the
			// client form.
			t, err := time.ParseInLocation("2006-01-02 15:04", v, tz)
			if err != nil {
				t, err = time.ParseInLocation("2006-01-02", v, tz)
			}
			if err != nil {
				bad("clientimport.err_expires", v)
			} else if !t.After(now) {
				bad("clientimport.err_expires_past", v)
			} else {
				in.ExpiresAt = t.Unix()
			}
		}

		rows = append(rows, row)
		if len(errs) > 50 {
			break
		}
	}
	if len(errs) == 0 && len(rows) == 0 {
		errs = append(errs, "clientimport.err_empty")
	}
	if len(errs) > 50 {
		errs = append(errs[:50], "import.err_more")
	}
	return rows, errs
}
