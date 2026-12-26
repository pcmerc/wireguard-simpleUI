package web

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// Limits of one import.
const (
	importMaxBytes = 256 << 10
	importMaxRows  = 500
)

// Import access modes: how imported users get in.
const (
	importInvite = "invite" // emailed invitation to set a password
	importSSO    = "sso"    // no password; single sign-on only
)

// importColumns are the CSV columns, in the order of the template.
var importColumns = []string{"username", "email", "display_name", "role", "groups", "client"}

type importForm struct {
	MailReady     bool
	LocalLogin    bool
	SSO           bool
	Access        string
	EmailVerified bool
	CreateClient  bool
	ClientLink    bool
	CSV           string
	Columns       []string
	MaxRows       int
	Results       []*importRow
	Created       int
}

type importRow struct {
	Line        int
	User        store.User
	GroupIDs    []string
	GroupNames  []string
	ClientName  string
	Invited     bool
	ClientID    string
	LinkEmailed bool
	Notes       []string // translated warnings
}

// keepGroups leaves the groups joined in the row, and returns the names of the
// others.
func (row *importRow) keepGroups(joined []string) (gone []string) {
	var kept []string
	for i, id := range row.GroupIDs {
		if slices.Contains(joined, id) {
			kept = append(kept, row.GroupNames[i])
		} else {
			gone = append(gone, row.GroupNames[i])
		}
	}
	row.GroupIDs, row.GroupNames = joined, kept
	return gone
}

// CanInvite reports whether users can be invited to set a password: not when
// nobody can sign in with one.
func (f *importForm) CanInvite() bool { return f.MailReady && f.LocalLogin }

func (s *Server) importOptions(r *http.Request, f *importForm) {
	f.MailReady, f.LocalLogin = s.svc.MailReady(r.Context()), s.cfg.Auth.LocalLogin
	f.SSO = len(s.cfg.Auth.Providers) > 0
	f.Columns = importColumns
	f.MaxRows = importMaxRows
}

func (s *Server) importPage(w http.ResponseWriter, r *http.Request, status int, f *importForm, errs []string) {
	s.importOptions(r, f)
	s.render(w, r, status, "users_import", &Page{Title: "import.title", Active: "users", Data: f, Errors: errs})
}

func (s *Server) handleUsersImport(w http.ResponseWriter, r *http.Request) {
	// Ask for a recent sign-in before the form is filled in, not after.
	if !s.requireRecentAuth(w, r, "/users/import") {
		return
	}
	f := &importForm{EmailVerified: true}
	s.importOptions(r, f)
	f.Access = importSSO
	if f.CanInvite() {
		f.Access = importInvite
	}
	s.importPage(w, r, http.StatusOK, f, nil)
}

func (s *Server) handleUsersImportPost(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rc := getRC(r)
	lang := s.i18n.Resolve(rc.user.Language, r)
	tr := func(key string, args ...any) string { return s.i18n.T(lang, key, args...) }

	// Every imported account is a new way in, as with a single user.
	if !s.requireRecentAuth(w, r, "/users/import") {
		return
	}
	f := &importForm{
		Access:        r.PostFormValue("access"),
		EmailVerified: r.PostFormValue("email_verified") == "on",
		CreateClient:  r.PostFormValue("create_client") == "on",
		ClientLink:    r.PostFormValue("client_link") == "on",
		CSV:           r.PostFormValue("csv"),
	}
	s.importOptions(r, f)
	if !f.CreateClient {
		f.ClientLink = false
	}

	var errs []string
	switch {
	case f.Access == importInvite && f.LocalLogin:
		if !f.MailReady {
			errs = append(errs, "user.err_mail_unavailable")
		}
	case f.Access == importSSO:
		if !f.SSO {
			errs = append(errs, "import.err_no_sso")
		}
	default:
		errs = append(errs, "import.err_access")
	}
	if f.ClientLink && !f.MailReady {
		errs = append(errs, "user.err_mail_unavailable")
	}

	data, readErrs := importData(r, &f.CSV, tr)
	errs = append(errs, readErrs...)

	var rows []*importRow
	if len(errs) == 0 {
		rows, errs = s.parseImport(r, data, f, tr)
	}
	if len(errs) > 0 {
		s.importPage(w, r, http.StatusUnprocessableEntity, f, errs)
		return
	}

	// Every row is valid: create the accounts. A row can still fail if
	// someone else takes the username or address meanwhile.
	//
	// Clients are applied to the interface and firewall once, after the
	// loop (and before their links are emailed), not once per client.
	//
	// Before each row and each email the sender is checked again: an
	// import that is running stops when its sender is signed out,
	// disabled or loses the role.
	var links []*importRow
	clients := map[*importRow]*store.Client{}
	gm, _, _ := s.nameMaps(r)
	sender := s.senderCheck(r)
	failed := false
	for _, row := range rows {
		if !sender.ok() {
			break
		}
		u := &row.User
		joined, err := s.svc.Store.CreateMember(ctx, u, row.GroupIDs)
		if err != nil {
			u.ID = "" // CreateUser assigns the ID before inserting
			if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrEmailInUse) {
				row.Notes = append(row.Notes, tr("import.note_conflict"))
				continue
			}
			// The rows before it are done, and are shown as such.
			s.log.Error("import: creating a user failed; the rows from here on were left out", "line", row.Line, "err", err)
			failed = true
			break
		}
		f.Created++
		if gone := row.keepGroups(joined); len(gone) > 0 {
			row.Notes = append(row.Notes, tr("import.note_group_gone", strings.Join(gone, ", ")))
		}
		d := &auditDetails{}
		d.text("import role=" + u.Role)
		d.list("groups", names(gm, row.GroupIDs))
		s.auditAll(r, "user.created", u.Username, d)

		if f.Access == importInvite {
			if exp, err := s.svc.SendAccountLink(ctx, u, rc.user, lang); err != nil {
				s.log.Warn("invitation not sent", "user", u.Username, "err", err)
				row.Notes = append(row.Notes, tr("import.note_invite_failed"))
			} else {
				row.Invited = true
				s.audit(r, "user.invited", u.Username, "link expires "+exp.UTC().Format(time.RFC3339))
			}
		}

		if f.CreateClient {
			in := core.ClientInput{Name: row.ClientName, Email: u.Email, Enabled: true, Keepalive: -1, OwnerID: u.ID}
			c, err := s.svc.CreateClientNoSync(ctx, in, rc.user.ID)
			var ve *core.ValidationError
			if errors.As(err, &ve) {
				row.Notes = append(row.Notes, tr("import.note_client_failed", strings.Join(ve.Errs, "; ")))
				continue
			} else if err != nil {
				s.log.Error("import: creating client failed", "user", u.Username, "err", err)
				row.Notes = append(row.Notes, tr("import.note_client_failed", tr("error.internal")))
				continue
			}
			row.ClientID = c.ID
			clients[row] = c
			s.auditAll(r, "client.created", c.Name, createdDetails(c, "import", gm, map[string]string{u.ID: u.Username}, ""))
			if f.ClientLink {
				links = append(links, row)
			}
		}
	}
	if len(clients) > 0 {
		if err := s.svc.Sync(ctx); err != nil {
			s.log.Error("import: applying clients failed", "err", err)
		}
	}
	for _, row := range links {
		if !sender.ok() {
			break
		}
		c := clients[row]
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
	note := stoppedNote(sender)
	if failed {
		note += " (stopped: a user could not be saved)"
	}
	s.audit(r, "users.imported", fmt.Sprintf("%d users", f.Created),
		fmt.Sprintf("rows=%d access=%s clients=%t links=%t", len(rows), f.Access, f.CreateClient, f.ClientLink)+note)
	if sender.stopped {
		redirect(w, r, "/login")
		return
	}
	f.Results = rows
	f.CSV = ""
	if failed || sender.err != nil {
		s.importPage(w, r, http.StatusInternalServerError, f, []string{"error.internal"})
		return
	}
	s.importPage(w, r, http.StatusOK, f, nil)
}

// parseImport reads and validates every row. It returns translated errors,
// one per problem, and creates nothing.
func (s *Server) parseImport(r *http.Request, data []byte, f *importForm, tr func(string, ...any) string) ([]*importRow, []string) {
	ctx := r.Context()
	cr, get, errs := openImport(data, importColumns, "username", "import.err_no_username", "import.err_empty", tr)
	if len(errs) > 0 {
		return nil, errs
	}

	failed := func(err error) ([]*importRow, []string) {
		s.log.Error("checking the accounts to import failed", "err", err)
		return nil, []string{"error.internal"}
	}
	groups, err := s.svc.Store.ListGroups(ctx)
	if err != nil {
		return failed(err)
	}
	var rows []*importRow
	usernames, emails := map[string]int{}, map[string]int{}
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
			errs = append(errs, tr("import.err_too_many", importMaxRows))
			break
		}
		row := &importRow{Line: line}
		bad := func(key string, args ...any) {
			errs = append(errs, tr("import.err_line", line, tr(key, args...)))
		}
		u := &row.User
		u.Username = core.NormalizeUsername(get(rec, "username"))
		if !core.ValidUsername(u.Username) {
			bad("import.err_username")
		} else if prev, dup := usernames[u.Username]; dup {
			bad("import.err_username_dup", prev)
		} else if _, err := s.svc.Store.GetUserByUsername(ctx, u.Username); err == nil {
			bad("import.err_username_taken", u.Username)
		} else if !errors.Is(err, store.ErrNotFound) {
			return failed(err)
		}
		usernames[u.Username] = line

		var ok bool
		if u.DisplayName, ok = core.CleanText(get(rec, "display_name"), 128); !ok {
			bad("import.err_display_name")
		}
		email, emailOK := core.NormalizeEmail(get(rec, "email"))
		u.Email = email
		switch {
		case !emailOK:
			bad("import.err_email")
		case u.Email == "":
			if f.Access == importInvite || f.ClientLink {
				bad("import.err_email_required")
			}
		default:
			if prev, dup := emails[u.Email]; dup {
				bad("import.err_email_dup", prev)
			} else if inUse, err := s.svc.Store.EmailInUse(ctx, u.Email, ""); err != nil {
				return failed(err)
			} else if inUse {
				bad("user.err_email_in_use")
			}
			emails[u.Email] = line
		}
		// Only an address an administrator confirms may link SSO identities.
		u.EmailVerified = u.Email != "" && f.EmailVerified

		u.Role = strings.ToLower(get(rec, "role"))
		if u.Role == "" {
			u.Role = rbac.RoleUser
		}
		switch {
		case u.Role == rbac.RoleAdmin:
			bad("import.err_admin")
		case !rbac.ValidRole(u.Role):
			bad("import.err_role", u.Role)
		}

		for _, name := range strings.Split(get(rec, "groups"), "|") {
			if name = strings.TrimSpace(name); name == "" {
				continue
			}
			i := matchGroup(groups, name)
			if i == -2 {
				bad("import.err_group_ambiguous", name)
				continue
			}
			if i < 0 {
				bad("import.err_group", name)
				continue
			}
			if !slices.Contains(row.GroupIDs, groups[i].ID) {
				row.GroupIDs = append(row.GroupIDs, groups[i].ID)
				row.GroupNames = append(row.GroupNames, groups[i].Name)
			}
		}

		if f.CreateClient {
			name := get(rec, "client")
			if name == "" {
				name = u.Username
			}
			if row.ClientName, ok = core.CleanText(name, 64); !ok || row.ClientName == "" {
				bad("import.err_client")
			}
		}
		u.ClientQuota = -1
		rows = append(rows, row)
		if len(errs) > 50 {
			break
		}
	}
	if len(errs) == 0 && len(rows) == 0 {
		errs = append(errs, "import.err_empty")
	}
	if len(errs) > 50 {
		errs = append(errs[:50], "import.err_more")
	}
	return rows, errs
}

// importData returns the uploaded file or, without one, the pasted text.
// An uploaded file replaces the pasted text, which is then cleared.
func importData(r *http.Request, pasted *string, tr func(string, ...any) string) ([]byte, []string) {
	data := []byte(*pasted)
	var errs []string
	if file, hdr, err := r.FormFile("file"); err == nil {
		defer file.Close()
		if hdr.Size > importMaxBytes {
			errs = append(errs, tr("import.err_too_large", importMaxBytes>>10))
		} else if b, err := io.ReadAll(io.LimitReader(file, importMaxBytes+1)); err != nil || len(b) > importMaxBytes {
			errs = append(errs, tr("import.err_too_large", importMaxBytes>>10))
		} else if len(bytes.TrimSpace(b)) > 0 {
			data = b
			*pasted = ""
		}
	} else if !errors.Is(err, http.ErrMissingFile) && !errors.Is(err, http.ErrNotMultipart) {
		errs = append(errs, "import.err_read")
	}
	if len(data) > importMaxBytes {
		errs = append(errs, tr("import.err_too_large", importMaxBytes>>10))
	}
	return data, errs
}

// openImport strips a byte order mark, picks the separator and checks the
// header row against columns. get returns a row's trimmed value of a column,
// or "" when the file has no such column.
func openImport(data []byte, columns []string, required, missingKey, emptyKey string, tr func(string, ...any) string) (cr *csv.Reader, get func(rec []string, name string) string, errs []string) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")) // UTF-8 BOM from spreadsheets
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil, []string{emptyKey}
	}
	cr = csv.NewReader(bytes.NewReader(data))
	cr.TrimLeadingSpace = true
	// Spreadsheets in many locales export with semicolons.
	if first, _, _ := bytes.Cut(data, []byte("\n")); !bytes.Contains(first, []byte(",")) && bytes.Contains(first, []byte(";")) {
		cr.Comma = ';'
	}

	header, err := cr.Read()
	if err != nil {
		return nil, nil, []string{tr("import.err_csv", err.Error())}
	}
	col := map[string]int{}
	for i, h := range header {
		h = strings.ToLower(strings.TrimSpace(h))
		if !slices.Contains(columns, h) {
			errs = append(errs, tr("import.err_column", h))
			continue
		}
		if _, dup := col[h]; dup {
			errs = append(errs, tr("import.err_column_dup", h))
		}
		col[h] = i
	}
	if _, ok := col[required]; !ok {
		errs = append(errs, missingKey)
	}
	if len(errs) > 0 {
		return nil, nil, errs
	}
	get = func(rec []string, name string) string {
		if i, ok := col[name]; ok && i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}
	return cr, get, nil
}

// matchGroup returns the index of the group called name, -1 if there is
// none and -2 if the name is ambiguous. An exact name wins. Otherwise the
// name may differ only in case, but must then match exactly one group:
// SQLite and PostgreSQL allow names that differ only in case.
func matchGroup(groups []*store.Group, name string) int {
	if i := slices.IndexFunc(groups, func(g *store.Group) bool { return g.Name == name }); i >= 0 {
		return i
	}
	i := -1
	for j, g := range groups {
		if strings.EqualFold(g.Name, name) {
			if i >= 0 {
				return -2
			}
			i = j
		}
	}
	return i
}
