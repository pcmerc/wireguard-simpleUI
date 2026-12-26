package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// ---- dashboard ----

type dashboard struct {
	Total, Enabled, Connected, Expiring int
	Rx, Tx                              int64
	Live                                []clientRow
	SyncedAt                            time.Time
	SyncErr                             string
	LimitsErr, RouteErr                 string
	FirewallBackend                     string
	FirewallErr                         string
	Device                              string
	Kind                                string
	Endpoint                            string
	ServerKey                           string
	Locations                           []locationRow
	Restricted                          bool        // see core.MainRestricted
	Gated                               []clientRow // the user's own clients that need a sign-in
	Alerts                              int         // problems that last
	Update                              core.Update
}

func (s *Server) buildDashboard(r *http.Request) (*dashboard, error) {
	rc := getRC(r)
	clients, err := s.svc.Store.ListClients(r.Context(), rc.subject.Scope())
	if err != nil {
		return nil, err
	}
	d := &dashboard{Device: s.svc.Device.Name(), Kind: s.svc.Device.Kind()}
	for _, row := range s.rows(r, clients) {
		d.Total++
		if row.Enabled {
			d.Enabled++
		}
		if row.Expiring {
			d.Expiring++
		}
		if row.HasStat {
			d.Rx = wg.AddBytes(d.Rx, row.Stat.RxBytes)
			d.Tx = wg.AddBytes(d.Tx, row.Stat.TxBytes)
		}
		if row.Connected {
			d.Connected++
			d.Live = append(d.Live, row)
		}
	}
	sort.Slice(d.Live, func(i, j int) bool {
		a, b := d.Live[i].Stat, d.Live[j].Stat
		return wg.AddBytes(a.TxBytes, a.RxBytes) > wg.AddBytes(b.TxBytes, b.RxBytes)
	})
	if rc.subject.IsAdmin() {
		var syncErr error
		d.SyncedAt, syncErr = s.svc.Status()
		if syncErr != nil {
			d.SyncErr = syncErr.Error()
		}
		if err := s.svc.LimitsErr(); err != nil {
			d.LimitsErr = err.Error()
		}
		if err := s.svc.RouteErr(); err != nil {
			d.RouteErr = err.Error()
		}
		var fwErr error
		d.FirewallBackend, fwErr = s.svc.Firewall.Status()
		if fwErr != nil {
			d.FirewallErr = fwErr.Error()
		}
		if st := s.settings(r); st != nil {
			d.Endpoint = wg.FormatEndpoint(st.Endpoint, st.ListenPort)
		}
		d.ServerKey, _ = s.svc.ServerPublicKey(r.Context())
	}
	if rc.subject.Can(rbac.SettingsManage) {
		open, err := s.svc.Store.OpenAlerts(r.Context())
		if err != nil {
			return nil, err
		}
		for _, a := range open {
			if a.Kind != core.AlertUpdate { // shown by itself
				d.Alerts++
			}
		}
		if d.Update, err = s.svc.Update(r.Context()); err != nil {
			return nil, err
		}
	}
	if rc.subject.Can(rbac.LocationsManage) {
		if s.svc.Distributed() {
			d.Locations, err = s.locationRows(r)
		} else {
			d.Restricted, err = core.MainRestricted(r.Context(), s.cfg, s.svc.Store)
		}
		if err != nil {
			return nil, err
		}
	}
	return d, nil
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	d, err := s.buildDashboard(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if d.Gated, err = s.ownGated(r); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "dashboard", &Page{Title: "dashboard.title", Active: "dashboard", Data: d})
}

func (s *Server) handleDashboardLive(w http.ResponseWriter, r *http.Request) {
	d, err := s.buildDashboard(r)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "dashboard", &Page{Partial: "dashboard_live", Data: d})
}

// ---- users ----

type userRow struct {
	*store.User
	Groups []string
	SSO    []string
	Locked bool
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	users, err := s.svc.Store.ListUsers(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	gm, _, _ := s.nameMaps(r)
	now := time.Now()
	var rows []userRow
	for _, u := range users {
		row := userRow{User: u, Locked: u.Locked(now)}
		ids, _ := s.svc.Store.UserGroupIDs(ctx, u.ID)
		for _, id := range ids {
			row.Groups = append(row.Groups, gm[id])
		}
		links, _ := s.svc.Store.ListSSOIdentities(ctx, u.ID)
		for _, l := range links {
			row.SSO = append(row.SSO, l.Provider)
		}
		rows = append(rows, row)
	}
	s.render(w, r, http.StatusOK, "users", &Page{Title: "users.title", Active: "users", Data: rows})
}

type userForm struct {
	IsNew          bool
	U              *store.User
	GroupIDs       []string
	Groups         []*store.Group
	SSO            []*store.SSOIdentity
	Recovery       int
	NewPassword    string
	Self           bool
	Locked         bool
	QuotaInherited bool
	MailReady      bool
	LocalLogin     bool // links to set a password are of use
	Sessions       []sessionRow
	Invite         bool // "send invitation" checked on the new-user form
	// Clients are those the account owns: disabling it cuts them off.
	Clients []clientRow
	// Bandwidth is what limits all of them together.
	Bandwidth []bandwidthRow
	// Shown is the account's fields as the form shows them (encodeShown of
	// store.FormFields), sent back with the form.
	Shown string
}

func (s *Server) userFormPage(w http.ResponseWriter, r *http.Request, status int, f *userForm, errs []string, flash string) {
	var err error
	if f.Groups, err = s.svc.Store.ListGroups(r.Context()); err != nil {
		s.serverError(w, r, err) // saving a form without them would end the memberships
		return
	}
	f.MailReady, f.LocalLogin = s.svc.MailReady(r.Context()), s.cfg.Auth.LocalLogin
	if !f.IsNew {
		f.SSO, _ = s.svc.Store.ListSSOIdentities(r.Context(), f.U.ID)
		f.Recovery, _ = s.svc.Store.CountRecoveryCodes(r.Context(), f.U.ID)
		f.Self = f.U.ID == getRC(r).user.ID
		f.Locked = f.U.Locked(time.Now())
		if f.Sessions, err = s.sessionRows(r, f.U.ID); err != nil {
			s.serverError(w, r, err)
			return
		}
		clients, err := s.svc.Store.ListClients(r.Context(), store.ClientScope{OwnerID: f.U.ID})
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		f.Clients = s.rows(r, clients)
		sortRows(f.Clients, "name", false)
	}
	title := "user.edit"
	if f.IsNew {
		title = "user.new"
	}
	p := &Page{Title: title, Active: "users", Data: f, Errors: errs}
	if a := s.access(r); a != nil && !f.IsNew {
		if b := s.userBandwidth(r, p, a, f.U.ID, f.U.Username); b.Shown() {
			f.Bandwidth = []bandwidthRow{b}
		}
	}
	if flash != "" {
		p.Flash, p.FlashKind = flash, flashKind(flash)
	}
	s.render(w, r, status, "user_form", p)
}

func (s *Server) handleUserNew(w http.ResponseWriter, r *http.Request) {
	invite := s.svc.MailReady(r.Context()) && s.cfg.Auth.LocalLogin
	s.userFormPage(w, r, http.StatusOK, &userForm{IsNew: true, Invite: invite, U: &store.User{Role: rbac.RoleUser, ClientQuota: -1, MustChangePassword: !invite}}, nil, "")
}

// parseUserForm reads common user fields into u.
func (s *Server) parseUserForm(r *http.Request, u *store.User) (groups []string, errs []string) {
	var ok bool
	u.Username = core.NormalizeUsername(r.PostFormValue("username"))
	if !core.ValidUsername(u.Username) {
		errs = append(errs, "username must be 2-64 characters: a-z, 0-9, . _ - @")
	}
	if u.DisplayName, ok = core.CleanText(r.PostFormValue("display_name"), 128); !ok {
		errs = append(errs, "display name is invalid")
	}
	prev := u.Email
	if u.Email, ok = core.NormalizeEmail(r.PostFormValue("email")); !ok {
		errs = append(errs, "email address is invalid")
	} else if u.ID != "" && mail.SameAddress(u.Email, prev) {
		// An account keeps its address, also one it shares from before
		// addresses were unique.
	} else if inUse, err := s.svc.Store.EmailInUse(r.Context(), u.Email, u.ID); err != nil {
		s.log.Error("looking for an account with the same email address failed", "err", err)
		errs = append(errs, "error.internal")
	} else if inUse {
		errs = append(errs, "user.err_email_in_use")
	}
	// Only an address an administrator confirms may link SSO identities.
	u.EmailVerified = u.Email != "" && r.PostFormValue("email_verified") == "on"
	u.Role = r.PostFormValue("role")
	if !rbac.ValidRole(u.Role) {
		errs = append(errs, "invalid role")
	}
	u.Disabled = r.PostFormValue("disabled") == "on"
	u.MustChangePassword = r.PostFormValue("must_change_password") == "on"
	u.ClientQuota = -1
	if v := strings.TrimSpace(r.PostFormValue("client_quota")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 || n > 10000 {
			errs = append(errs, "quota must be empty (inherit) or 0-10000")
		}
		u.ClientQuota = n
	}
	u.Bandwidth = parseOwnBandwidth(r)
	if err := s.svc.CheckUserBandwidth(r.Context(), u.Bandwidth); err != nil {
		ve := validationErrs(err)
		if ve == nil {
			s.log.Error("checking the limits of a user failed", "err", err)
			ve = []string{"error.internal"}
		}
		errs = append(errs, ve...)
	}
	all, err := s.svc.Store.ListGroups(r.Context())
	if err != nil {
		s.log.Error("listing the groups failed", "err", err)
		errs = append(errs, "error.internal")
	}
	known := make(map[string]bool, len(all))
	for _, g := range all {
		known[g.ID] = true
	}
	for _, id := range r.PostForm["groups"] {
		if err != nil || known[id] { // not saved without the list, but shown again
			groups = append(groups, id)
		}
	}
	return groups, errs
}

func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	_ = r.ParseForm()
	u := &store.User{}
	groups, errs := s.parseUserForm(r, u)
	// Every new account is a new way in (an invitation can go to any
	// address), so creating one needs a recent sign-in.
	if !s.requireRecentAuth(w, r, "/users/new") {
		return
	}
	invite := r.PostFormValue("send_invite") == "on" && s.cfg.Auth.LocalLogin
	password := r.PostFormValue("password")
	generated := false
	if invite {
		// The user chooses their own password through the emailed link;
		// the administrator never sees or sets it.
		password = ""
		u.MustChangePassword = false
		if u.Email == "" {
			errs = append(errs, "user.err_invite_email")
		}
		if !s.svc.MailReady(ctx) {
			errs = append(errs, "user.err_mail_unavailable")
		}
	} else if password == "" && r.PostFormValue("generate_password") == "on" {
		password, generated = auth.GeneratePassword(), true
	}
	if password != "" {
		if err := auth.CheckPasswordPolicy(password, u.Username); err != nil {
			errs = append(errs, err.Error())
		}
	} else if !invite && len(s.cfg.Auth.Providers) == 0 {
		errs = append(errs, "password.required")
	}
	if len(errs) == 0 {
		if password != "" {
			h, err := auth.HashPassword(ctx, password)
			if err != nil {
				s.serverError(w, r, err)
				return
			}
			u.PasswordHash = h
		}
		// Those deleted meanwhile are left out.
		joined, err := s.svc.Store.CreateMember(ctx, u, groups)
		if err == nil {
			groups = joined
		} else if errors.Is(err, store.ErrConflict) {
			errs = append(errs, "username already exists")
		} else if errors.Is(err, store.ErrEmailInUse) {
			errs = append(errs, "user.err_email_in_use")
		} else {
			s.serverError(w, r, err)
			return
		}
	}
	if len(errs) > 0 {
		s.userFormPage(w, r, http.StatusUnprocessableEntity, &userForm{IsNew: true, Invite: invite, U: u, GroupIDs: groups}, errs, "")
		return
	}
	d := &auditDetails{}
	d.text("role=" + u.Role)
	d.list("groups", s.auditGroups(r)(groups))
	if u.Bandwidth.Set {
		d.text("their own bandwidth: " + u.Bandwidth.String())
	}
	s.auditAll(r, "user.created", u.Username, d)
	f := &userForm{U: u, GroupIDs: groups, Shown: encodeShown(store.FormFields(u, groups))}
	if generated {
		f.NewPassword = password // shown once
	}
	flash := "flash.user_created"
	if invite {
		rc := getRC(r)
		if exp, err := s.svc.SendAccountLink(ctx, u, rc.user, s.i18n.Resolve(rc.user.Language, r)); errors.Is(err, store.ErrUserChanged) || errors.Is(err, store.ErrNotFound) {
			flash = "flash.err_link_changed"
		} else if err != nil {
			s.log.Warn("invitation not sent", "user", u.Username, "err", err)
			if flash = "error.internal"; errors.Is(err, core.ErrMailUnavailable) {
				flash = "flash.err_invite_not_sent"
			}
		} else {
			s.audit(r, "user.invited", u.Username, "link expires "+exp.UTC().Format(time.RFC3339))
			flash = "flash.invite_sent"
		}
	}
	s.userFormPage(w, r, http.StatusOK, f, nil, flash)
}

// userFieldLabels and groupFieldLabels are the form labels of the fields,
// by their names in store.ChangedError.
var (
	userFieldLabels = map[string]string{
		"username": "user.username", "email": "client.email", "display_name": "user.display_name", "role": "user.role",
		"disabled": "user.disabled", "must_change": "user.must_change", "client_quota": "user.quota", "bandwidth": "bandwidth.title",
	}
	groupFieldLabels = map[string]string{"name": "group.name", "description": "group.description", "client_quota": "user.quota",
		"sign_in_hours": "access.sign_in_hours", "client_bandwidth": "bandwidth.each_client", "member_bandwidth": "bandwidth.each_user"}
)

// changedFields is the message key, translated with the labels of the
// fields someone else changed.
func (s *Server) changedFields(r *http.Request, key string, labels map[string]string, fields []string) string {
	names := make([]string, 0, len(fields))
	for _, f := range fields {
		names = append(names, s.tr(r, labels[f]))
	}
	return s.tr(r, key, strings.Join(names, ", "))
}

// setUserFields writes the user form's fields f, except the groups, into u.
func setUserFields(u *store.User, f store.UserFields) {
	u.Username, u.Email, u.EmailVerified, u.DisplayName = f.Username, f.Email, f.EmailVerified, f.DisplayName
	u.Role, u.Disabled, u.MustChangePassword, u.ClientQuota, u.Bandwidth = f.Role, f.Disabled, f.MustChange, f.ClientQuota, f.Bandwidth
}

func (s *Server) loadUser(w http.ResponseWriter, r *http.Request) (*store.User, bool) {
	u, err := s.svc.Store.GetUser(r.Context(), r.PathValue("id"))
	return u, s.found(w, r, err)
}

func (s *Server) loadGroup(w http.ResponseWriter, r *http.Request) (*store.Group, bool) {
	g, err := s.svc.Store.GetGroup(r.Context(), r.PathValue("id"))
	return g, s.found(w, r, err)
}

// found reports whether err is nil, and answers otherwise: that there is no
// such page, when what the address names, or the own account, is not there or
// not any more.
func (s *Server) found(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case errors.Is(err, store.ErrNotFound), errors.Is(err, core.ErrLocation), errors.Is(err, core.ErrLocationNotReady):
		s.notFound(w, r)
	case err != nil:
		s.serverError(w, r, err)
	}
	return err == nil
}

func (s *Server) handleUserEdit(w http.ResponseWriter, r *http.Request) {
	u, ok := s.loadUser(w, r)
	if !ok {
		return
	}
	ids, err := s.svc.Store.UserGroupIDs(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.userFormPage(w, r, http.StatusOK, &userForm{U: u, GroupIDs: ids, Shown: encodeShown(store.FormFields(u, ids))}, nil, "")
}

func (s *Server) handleUserUpdate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u, ok := s.loadUser(w, r)
	if !ok {
		return
	}
	_ = r.ParseForm()
	updated := *u
	groups, errs := s.parseUserForm(r, &updated)
	want := store.FormFields(&updated, groups)
	// The form sends the fields as it showed them: the save writes only
	// what the administrator changed, so a form opened before someone else
	// changed the account (another administrator, its user, a sign-in)
	// does not undo that. A form without them (from before an upgrade) is
	// refused like a stale one.
	var shown store.UserFields
	if !decodeShown(r.PostFormValue("shown"), &shown) {
		errs = append(errs, "user.err_changed")
	}
	// Changes to administrator accounts, whatever gives an account more (its
	// role, a group, or that it can be used again), and changing where its
	// password resets go (or which SSO identity it links to) need a recent
	// sign-in.
	emailChanged := !mail.SameAddress(shown.Email, want.Email) || shown.EmailVerified != want.EmailVerified
	more := shown.Role != want.Role || shown.Disabled && !want.Disabled || hasNew(shown.Groups, want.Groups)
	if (u.Role == rbac.RoleAdmin || more || emailChanged) && !s.requireRecentAuth(w, r, "/users/"+u.ID) {
		return
	}
	if u.ID == getRC(r).user.ID && (want.Disabled != shown.Disabled || want.Role != shown.Role) {
		errs = append(errs, "user.err_self")
	}
	var saved *store.UserSaved
	sentShown := r.PostFormValue("shown")
	if len(errs) == 0 {
		var err error
		saved, err = s.svc.Store.UpdateUserForm(ctx, u.ID, shown, want)
		var ce *store.ChangedError
		switch {
		case errors.As(err, &ce):
			// Named, and shown again as they are now (as shown, too), so
			// that saving again writes the administrator's other changes.
			errs = append(errs, s.changedFields(r, "user.err_changed_fields", userFieldLabels, ce.Fields))
			if cur, err := s.svc.Store.GetUser(ctx, u.ID); err == nil {
				now := store.FormFields(cur, nil)
				shown.Refresh(now, ce.Fields)
				want.Refresh(now, ce.Fields)
				setUserFields(&updated, want)
				sentShown = encodeShown(shown)
			}
		case errors.Is(err, store.ErrUserChanged):
			errs = append(errs, "user.err_changed")
		case errors.Is(err, store.ErrLastAdmin):
			errs = append(errs, "user.err_last_admin")
		case errors.Is(err, store.ErrNotFound):
			s.notFound(w, r)
			return
		case errors.Is(err, store.ErrConflict):
			errs = append(errs, "username already exists")
		case errors.Is(err, store.ErrEmailInUse):
			errs = append(errs, "user.err_email_in_use")
		case err != nil:
			s.serverError(w, r, err)
			return
		}
	}
	if len(errs) > 0 {
		// As sent, with the fields as shown that it was sent with, except
		// those refused as changed meanwhile.
		s.userFormPage(w, r, http.StatusUnprocessableEntity, &userForm{U: &updated, GroupIDs: groups, Shown: sentShown}, errs, "")
		return
	}
	before, after := saved.Before, saved.After
	// A new role and a disable also ended the account's sessions
	// (UpdateUserForm).
	// A new address also revoked the pending links (UpdateUserForm).
	if !mail.SameAddress(before.Email, after.Email) {
		s.notifyEmailChange(r, before, after)
	}
	d := &auditDetails{}
	d.text(fmt.Sprintf("role=%s disabled=%t groups=%d", after.Role, after.Disabled, len(saved.Groups)))
	d.fields(store.FormFields(before, nil), store.FormFields(after, nil))
	gm, _, _ := s.nameMaps(r)
	d.change("groups", names(gm, saved.GroupsWere), names(gm, saved.Groups))
	if before.Disabled != after.Disabled {
		if err := s.offboarded(ctx, d, after); err != nil {
			s.log.Error("listing the clients of an account failed", "user", after.ID, "err", err)
		}
	}
	s.auditAll(r, "user.updated", after.Username, d)
	redirect(w, r, "/users/"+u.ID+"?flash=flash.user_updated")
}

// hasNew reports whether want has any that shown has not.
func hasNew(shown, want []string) bool {
	return slices.ContainsFunc(want, func(id string) bool { return !slices.Contains(shown, id) })
}

// offboarded adds to d which clients are cut off with the account u, or work
// again with it.
func (s *Server) offboarded(ctx context.Context, d *auditDetails, u *store.User) error {
	clients, err := s.svc.Store.ListClients(ctx, store.ClientScope{OwnerID: u.ID})
	if err != nil {
		return err
	}
	a, err := s.svc.Store.ReadAccess(ctx)
	if err != nil {
		return err
	}
	var list []string
	for _, c := range clients {
		// One that works without its owner still needs their sign-in when its
		// group does.
		if c.Enabled && !c.Expired(time.Now()) && (!c.KeepWithoutOwner || u.Disabled && a.SignInHours(c) > 0) {
			list = append(list, auditText(c.Name))
		}
	}
	if len(list) == 0 {
		return nil
	}
	label := "clients cut off"
	if !u.Disabled {
		label = "clients work again"
	}
	d.list(label, list)
	return nil
}

func (s *Server) handleUserAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u, ok := s.loadUser(w, r)
	if !ok {
		return
	}
	self := u.ID == getRC(r).user.ID
	// The session a change of the administrator's own account keeps.
	keep := ""
	if self {
		keep = getRC(r).session.IDHash
	}
	switch r.PostFormValue("action") {
	case "reset_password", "reset_2fa", "send_link", "unlink_sso", "unlock", "delete", "revoke_sessions", "end_session":
		// Actions that hand over or remove someone's access need a recent
		// sign-in, and so does lifting a lock: it is what holds up guesses of
		// the password. Ending sessions does too: whoever has one that is not
		// theirs could keep everybody else signed out.
		if !s.requireRecentAuth(w, r, "/users/"+u.ID) {
			return
		}
	}
	switch r.PostFormValue("action") {
	case "reset_password":
		pw := auth.GeneratePassword()
		h, err := auth.HashPassword(ctx, pw)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		// Only the password: the rest of u was loaded before and may be
		// out of date.
		// It also revokes the pending links, in the same transaction, so
		// a link in use cannot set its password over this one, and ends
		// the account's sessions: whoever held the old password is signed
		// out, also when administrators reset their own. Their session gets
		// another token then.
		hash, use := s.newToken(w, r)
		if err := s.svc.Store.SetPassword(ctx, u.ID, h, true, keep, hash); errors.Is(err, store.ErrNotFound) {
			s.notFound(w, r)
			return
		} else if err != nil {
			s.serverError(w, r, err)
			return
		}
		if self {
			use()
		}
		u.PasswordHash, u.MustChangePassword = h, true
		s.audit(r, "user.password_reset", u.Username, "")
		if !self {
			s.svc.NotifySecurity(ctx, u, core.NoticePasswordResetAdmin, "")
		}
		// Reloaded, so the form shows (and saves over) the account as it is.
		if cur, err := s.svc.Store.GetUser(ctx, u.ID); err == nil {
			u = cur
		}
		ids, _ := s.svc.Store.UserGroupIDs(ctx, u.ID)
		s.userFormPage(w, r, http.StatusOK, &userForm{U: u, GroupIDs: ids, NewPassword: pw, Shown: encodeShown(store.FormFields(u, ids))}, nil, "flash.password_reset")
		return
	case "reset_2fa":
		// It ends the account's sessions, but this one on one's own.
		// The app, the passkeys and the recovery codes.
		if err := s.svc.Store.Reset2FA(ctx, u.ID, keep); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "user.2fa_reset", u.Username, "")
		if !self {
			s.svc.NotifySecurity(ctx, u, core.Notice2FAReset, "")
		}
		redirect(w, r, "/users/"+u.ID+"?flash=flash.2fa_reset")
	case "send_link":
		if !s.cfg.Auth.LocalLogin { // nobody signs in with a password
			redirect(w, r, "/users/"+u.ID+"?flash=flash.err_invite_not_sent")
			return
		}
		rc := getRC(r)
		if !s.mailSend.Allow("u:" + rc.user.ID) {
			redirect(w, r, "/users/"+u.ID+"?flash=flash.err_rate_limited")
			return
		}
		// Sent only if the account is still as read: the same address and
		// password state, and enabled (store.CreateAccountToken).
		exp, err := s.svc.SendAccountLink(ctx, u, rc.user, s.i18n.Resolve(rc.user.Language, r))
		if errors.Is(err, store.ErrUserChanged) || errors.Is(err, store.ErrNotFound) {
			redirect(w, r, "/users/"+u.ID+"?flash=flash.err_link_changed")
			return
		}
		if err != nil && !errors.Is(err, core.ErrMailUnavailable) {
			s.serverError(w, r, err)
			return
		} else if err != nil {
			s.log.Warn("account link not sent", "user", u.Username, "err", err)
			redirect(w, r, "/users/"+u.ID+"?flash=flash.err_invite_not_sent")
			return
		}
		kind := "invitation"
		if u.PasswordHash != "" {
			kind = "password reset link"
		}
		s.audit(r, "user.link_sent", u.Username, kind+"; expires "+exp.UTC().Format(time.RFC3339))
		redirect(w, r, "/users/"+u.ID+"?flash=flash.invite_sent")
	case "unlock":
		if err := s.svc.Store.UnlockUser(ctx, u.ID); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "user.unlocked", u.Username, "")
		redirect(w, r, "/users/"+u.ID+"?flash=flash.user_unlocked")
	case "reset_data":
		was, err := s.svc.ResetBandwidth(ctx, store.UserSubject(u.ID))
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "user.data_reset", u.Username, movedText(was))
		redirect(w, r, "/users/"+u.ID+"?flash=flash.data_reset")
	case "revoke_sessions":
		if err := s.svc.Store.DeleteUserSessions(ctx, u.ID, keep); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "user.sessions_revoked", u.Username, "")
		redirect(w, r, "/users/"+u.ID+"?flash=flash.sessions_revoked")
	case "end_session":
		switch err := s.endSession(r, u, r.PostFormValue("session")); {
		case errors.Is(err, store.ErrNotFound):
			redirect(w, r, "/users/"+u.ID+"?flash=flash.err_session_gone")
		case err != nil:
			s.serverError(w, r, err)
		default:
			redirect(w, r, "/users/"+u.ID+"?flash=flash.session_ended")
		}
	case "unlink_sso":
		// It ends the account's sessions, but this one on one's own.
		if err := s.svc.Store.UnlinkSSOIdentities(ctx, u.ID, keep); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "user.sso_unlinked", u.Username, "")
		redirect(w, r, "/users/"+u.ID+"?flash=flash.user_updated")
	case "delete":
		if self {
			redirect(w, r, "/users/"+u.ID+"?flash=flash.err_self")
			return
		}
		// The store refuses to delete the last enabled administrator,
		// counted in the same transaction.
		disabled, err := s.svc.Store.DeleteUser(ctx, u.ID)
		switch {
		case errors.Is(err, store.ErrLastAdmin):
			redirect(w, r, "/users/"+u.ID+"?flash=flash.err_last_admin")
			return
		case errors.Is(err, store.ErrNotFound):
			s.notFound(w, r)
			return
		case err != nil:
			s.serverError(w, r, err)
			return
		}
		d := &auditDetails{}
		if len(disabled) > 0 {
			for i, name := range disabled {
				disabled[i] = auditText(name)
			}
			d.list("clients disabled", disabled)
			// Synced after the answer (lockWatch): it may be for someone
			// who is connected through the VPN.
		}
		s.auditAll(r, "user.deleted", u.Username, d)
		redirect(w, r, "/users?flash=flash.user_deleted")
	default:
		s.errorPage(w, r, http.StatusBadRequest, "error.bad_request")
	}
}

// ---- groups ----

func (s *Server) handleGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := s.svc.Store.ListGroups(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	clients, _ := s.svc.Store.ListClients(r.Context(), store.ClientScope{All: true})
	counts := map[string]int{}
	for _, c := range clients {
		counts[c.GroupID]++
	}
	restricted := map[string]bool{}
	signIn := map[string]int64{}
	access := s.access(r)
	for _, g := range groups {
		restricted[g.ID] = restricts(access, g.ID)
		if access != nil {
			signIn[g.ID] = access.SignIn[g.ID]
		}
	}
	s.render(w, r, http.StatusOK, "groups", &Page{Title: "groups.title", Active: "groups",
		Data: map[string]any{"Groups": groups, "ClientCounts": counts, "Restricted": restricted, "SignIn": signIn}})
}

type groupForm struct {
	IsNew   bool
	G       *store.Group
	Members []string
	Users   []*store.User
	Access  accessForm
	// Shown is the group's fields as the form shows them (encodeShown of
	// store.GroupFormFields), sent back with the form.
	Shown string
}

func (s *Server) groupFormPage(w http.ResponseWriter, r *http.Request, status int, f *groupForm, errs []string) {
	var err error
	if f.Users, err = s.svc.Store.ListUsers(r.Context()); err != nil {
		s.serverError(w, r, err) // saving a form without them would end the memberships
		return
	}
	if f.Access.All, err = s.svc.Store.ListResources(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	id := f.G.ID
	if f.IsNew {
		id = "new" // no client has it
	}
	if err := s.signInInfo(r, &f.Access, id); err != nil {
		s.serverError(w, r, err)
		return
	}
	title := "group.edit"
	if f.IsNew {
		title = "group.new"
	}
	s.render(w, r, status, "group_form", &Page{Title: title, Active: "groups", Data: f, Errors: errs})
}

// handleGroupNew asks for a recent sign-in first, as saving the group does
// (see handleResourceNew).
func (s *Server) handleGroupNew(w http.ResponseWriter, r *http.Request) {
	if !s.requireRecentAuth(w, r, "/groups/new") {
		return
	}
	s.groupFormPage(w, r, http.StatusOK, &groupForm{IsNew: true, G: &store.Group{ClientQuota: -1}}, nil)
}

func (s *Server) parseGroupForm(r *http.Request, g *store.Group) (members []string, errs []string) {
	_ = r.ParseForm()
	var ok bool
	if g.Name, ok = core.CleanText(r.PostFormValue("name"), 128); !ok || g.Name == "" {
		errs = append(errs, "name is required (max 128 characters)")
	}
	if g.Description, ok = core.CleanText(r.PostFormValue("description"), 500); !ok {
		errs = append(errs, "description is too long")
	}
	g.ClientQuota = -1
	if v := strings.TrimSpace(r.PostFormValue("client_quota")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 || n > 10000 {
			errs = append(errs, "quota must be empty or 0-10000")
		}
		g.ClientQuota = n
	}
	users, err := s.svc.Store.ListUsers(r.Context())
	if err != nil {
		s.log.Error("listing the users failed", "err", err)
		errs = append(errs, "error.internal")
	}
	known := make(map[string]bool, len(users))
	for _, u := range users {
		known[u.ID] = true
	}
	for _, id := range r.PostForm["members"] {
		if err != nil || known[id] { // not saved without the list, but shown again
			members = append(members, id)
		}
	}
	return members, errs
}

func (s *Server) handleGroupCreate(w http.ResponseWriter, r *http.Request) {
	if !s.requireRecentAuth(w, r, "/groups/new") {
		return
	}
	g := &store.Group{}
	members, errs := s.parseGroupForm(r, g)
	access := parseAccess(r)
	if len(errs) == 0 {
		if err := s.svc.CreateGroup(r.Context(), g, members, access); errors.Is(err, store.ErrConflict) {
			errs = append(errs, "a group with this name already exists")
		} else if ve := validationErrs(err); ve != nil {
			errs = append(errs, ve...)
		} else if err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	if len(errs) > 0 {
		s.groupFormPage(w, r, http.StatusUnprocessableEntity, &groupForm{IsNew: true, G: g, Members: members, Access: accessForm{GroupAccess: access}}, errs)
		return
	}
	d := &auditDetails{}
	d.list("members", s.userLabels(r)(members))
	s.accessDetail(r, d, access)
	s.auditAll(r, "group.created", g.Name, d)
	redirect(w, r, "/groups?flash=flash.group_saved")
}

func (s *Server) handleGroupEdit(w http.ResponseWriter, r *http.Request) {
	g, ok := s.loadGroup(w, r)
	if !ok {
		return
	}
	f, err := s.storedGroupForm(r, g)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.groupFormPage(w, r, http.StatusOK, f, nil)
}

// storedGroupForm returns the form of g as it is stored.
func (s *Server) storedGroupForm(r *http.Request, g *store.Group) (*groupForm, error) {
	members, err := s.svc.Store.GroupMemberIDs(r.Context(), g.ID)
	if err != nil {
		return nil, err
	}
	access, err := s.svc.Store.GroupAccess(r.Context(), g.ID)
	if err != nil {
		return nil, err
	}
	return &groupForm{G: g, Members: members, Access: accessForm{GroupAccess: access},
		Shown: encodeShown(store.GroupFormFields(g, members, &access))}, nil
}

func (s *Server) handleGroupUpdate(w http.ResponseWriter, r *http.Request) {
	g, ok := s.loadGroup(w, r)
	if !ok {
		return
	}
	members, errs := s.parseGroupForm(r, g)
	// As the user form: only what the administrator changed is written,
	// and only the accounts they checked or unchecked join or leave the
	// group, so a form opened before another administrator changed the
	// group or its members does not undo that.
	var shown store.GroupFields
	if !decodeShown(r.PostFormValue("shown"), &shown) {
		errs = append(errs, "group.err_changed")
	}
	sentShown := r.PostFormValue("shown")
	access := parseAccess(r)
	// Another name gives other accounts the group: single sign-on finds the
	// groups of its mappings by their names.
	more := hasNew(shown.Members, members) || shown.Name != g.Name || shown.Access != nil && !shown.Access.SameReach(access)
	if more && !s.requireRecentAuth(w, r, "/groups/"+g.ID) {
		return
	}
	var saved *store.GroupSaved
	if len(errs) == 0 {
		var err error
		want := store.GroupFormFields(g, members, &access)
		saved, err = s.svc.UpdateGroup(r.Context(), g.ID, shown, want)
		ve := validationErrs(err)
		var ce *store.ChangedError
		switch {
		case ve != nil:
			errs = append(errs, ve...)
		case errors.As(err, &ce):
			// As on the user form.
			errs = append(errs, s.changedFields(r, "group.err_changed_fields", groupFieldLabels, ce.Fields))
			if cur, err := s.svc.Store.GetGroup(r.Context(), g.ID); err == nil {
				now := store.GroupFormFields(cur, nil, nil)
				if a, err := s.svc.Store.GroupAccess(r.Context(), g.ID); err == nil {
					now.Access = &a
				}
				shown.Refresh(now, ce.Fields)
				want.Refresh(now, ce.Fields)
				g.Name, g.Description, g.ClientQuota = want.Name, want.Description, want.ClientQuota
				access = *want.Access
				sentShown = encodeShown(shown)
			}
		case errors.Is(err, store.ErrGroupChanged):
			errs = append(errs, "group.err_changed")
		case errors.Is(err, store.ErrNotFound):
			s.notFound(w, r)
			return
		case errors.Is(err, store.ErrConflict):
			errs = append(errs, "a group with this name already exists")
		case err != nil:
			s.serverError(w, r, err)
			return
		}
	}
	if len(errs) > 0 {
		s.groupFormPage(w, r, http.StatusUnprocessableEntity, &groupForm{G: g, Members: members, Access: accessForm{GroupAccess: access}, Shown: sentShown}, errs)
		return
	}
	d := &auditDetails{}
	d.text(fmt.Sprintf("members=%d quota=%d", len(saved.Members), saved.ClientQuota))
	if saved.NameWas != saved.Name {
		d.text("name: " + auditText(saved.NameWas) + " -> " + auditText(saved.Name))
	}
	label := s.userLabels(r)
	d.change("members", label(saved.MembersWere), label(saved.Members))
	s.accessDiff(r, d, saved.Before, saved.After)
	s.auditAll(r, "group.updated", saved.Name, d)
	redirect(w, r, "/groups?flash=flash.group_saved")
}

func (s *Server) handleGroupDelete(w http.ResponseWriter, r *http.Request) {
	g, ok := s.loadGroup(w, r)
	if !ok {
		return
	}
	if !s.requireRecentAuth(w, r, "/groups/"+g.ID) {
		return
	}
	members, err := s.svc.Store.GroupMemberIDs(r.Context(), g.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var we *core.WidenError
	access, err := s.svc.DeleteGroup(r.Context(), g.ID)
	if errors.As(err, &we) {
		key := "group.err_widen"
		if we.Access {
			key = "group.err_widen_access"
		}
		msg := s.tr(r, key, strings.Join(we.Clients, ", "))
		f, err := s.storedGroupForm(r, g)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		s.groupFormPage(w, r, http.StatusConflict, f, []string{msg})
		return
	} else if !s.found(w, r, err) {
		return
	}
	d := &auditDetails{}
	d.list("members", s.userLabels(r)(members))
	s.accessDetail(r, d, access)
	s.auditAll(r, "group.deleted", g.Name, d)
	redirect(w, r, "/groups?flash=flash.group_deleted")
}

// ---- settings ----

// ssoProviderView is the read-only summary of a sign-in provider shown in
// the settings. Providers are defined only in the configuration file: they
// decide who may sign in and with which role, so a stolen administrator
// session must not be able to add one. Secrets are never included.
type ssoProviderView struct {
	ID, Name, Type, Issuer string
	RedirectURI            string
	AutoCreate             bool
	DefaultRole            string
	Emails                 int      // allowlisted addresses (count only)
	Domains, Orgs          []string // allowlisted domains and GitHub organizations
	Mappings               int      // role and group claim mappings
	SyncOnLogin            bool
}

func ssoProviderViews(cfgs []config.ProviderConfig, baseURL string) []ssoProviderView {
	out := make([]ssoProviderView, 0, len(cfgs))
	for _, c := range cfgs {
		v := ssoProviderView{ID: c.ID, Name: c.DisplayName, Type: c.Type, AutoCreate: c.AutoCreate,
			DefaultRole: c.DefaultRole, Emails: len(c.AllowedEmails), Domains: c.AllowedDomains, Orgs: c.AllowedOrgs,
			Mappings: len(c.RoleMappings) + len(c.GroupMappings), SyncOnLogin: c.SyncOnLogin}
		if c.Type == "oidc" {
			v.Issuer = c.IssuerURL
		}
		if baseURL != "" {
			v.RedirectURI = baseURL + "/auth/" + c.ID + "/callback"
		}
		out = append(out, v)
	}
	return out
}

type settingsData struct {
	S              core.Settings
	ServerKey      string
	Implementation string
	ActiveFirewall string
	FirewallErr    string
	Interface      string
	Roles          []string
	LocalLogin     bool
	Providers      []ssoProviderView
	// Passkeys: passkeys can be used on this site.
	Passkeys bool

	// Email
	Locks          core.SMTPLocks
	Mail           mail.Config // effective configuration (password removed)
	MailErr        string
	MailConfigured bool
	PasswordSet    bool
	PasswordAgain  bool // one was entered, and is not shown again
	PasswordClear  bool // the box to remove it was ticked
	BaseURL        string
	Securities     []string
	Version        string // see settingsVersion
	MailVersion    string

	// Unused is how many clients are about to be disabled for not being
	// used (-1: unknown, or none is).
	Unused int
	// Update is what is known about newer versions.
	Update core.Update
	// AdminNetworks are where administrators may work from; AdminLocked:
	// by the configuration. Address is the sender's as the server sees it.
	AdminNetworks []string
	AdminLocked   bool
	Address       string
}

// settingsVersion identifies what the first form of the settings page shows
// and saves of st, and mailVersion what the Email form does. A form is saved
// only while the settings are still those it was made from: it writes all
// its fields, and would undo what someone else changed since.
func settingsVersion(st core.Settings) string {
	mailOnly(&st, core.Settings{})
	st.LocationName, st.MainLocationOff, st.WorkerOfflineHours = "", false, 0 // the locations page's
	return versionOf(st)
}

func mailVersion(st core.Settings) string {
	var m core.Settings
	mailOnly(&m, st)
	m.SMTP.Password = "" // is not shown
	return versionOf(m)
}

// mailOnly sets in dst what the Email form saves, as it is in src.
func mailOnly(dst *core.Settings, src core.Settings) {
	dst.SMTP, dst.InviteLinkHours, dst.ExpiryWarningDays = src.SMTP, src.InviteLinkHours, src.ExpiryWarningDays
	dst.SelfServiceReset, dst.SecurityNotifications = src.SelfServiceReset, src.SecurityNotifications
}

func versionOf(st core.Settings) string {
	b, _ := json.Marshal(st)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// mailEntered shows what was entered in the Email form, when it is the answer
// to it, and reports whether emails would be sent another way with it.
func (d *settingsData) mailEntered(r *http.Request, stored *core.Settings) bool {
	if r.Method != http.MethodPost || r.PostFormValue("version") != mailVersion(*stored) {
		return false
	}
	// What the configuration decides is not sent: its fields are disabled.
	shown, m := d.Mail, &d.Mail
	for name, field := range map[string]*string{"smtp_host": &m.Host, "smtp_username": &m.Username, "smtp_from": &m.From, "smtp_from_name": &m.FromName, "smtp_security": &m.Security} {
		if r.PostForm.Has(name) {
			*field = r.PostFormValue(name)
		}
	}
	for name, field := range map[string]*int{"smtp_port": &m.Port, "invite_link_hours": &d.S.InviteLinkHours, "expiry_warning_days": &d.S.ExpiryWarningDays} {
		if n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue(name))); err == nil {
			*field = n
		} else if name == "smtp_port" && r.PostForm.Has(name) {
			m.Port = 0
		}
	}
	d.S.SelfServiceReset = r.PostFormValue("self_service_reset") == "on"
	d.S.SecurityNotifications = r.PostFormValue("security_notifications") == "on"
	d.PasswordAgain, d.PasswordClear = r.PostFormValue("smtp_password") != "", r.PostFormValue("smtp_clear_password") == "on"
	return d.PasswordAgain || d.PasswordClear || m.Host != shown.Host || m.Port != shown.Port || m.Username != shown.Username ||
		m.From != shown.From || m.FromName != shown.FromName || m.Security != shown.Security
}

// settingsPage shows st, made from the settings stored.
func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request, status int, stored, st core.Settings, errs []string, flash string) {
	d := settingsData{S: st, Version: settingsVersion(stored), MailVersion: mailVersion(stored), Implementation: s.cfg.WireGuard.Implementation, Interface: s.svc.Device.Name(), Roles: rbac.Roles,
		LocalLogin: s.cfg.Auth.LocalLogin, Providers: ssoProviderViews(s.cfg.Auth.Providers, s.cfg.BaseURL), Passkeys: s.passkeys != nil}
	d.ServerKey, _ = s.svc.ServerPublicKey(r.Context())
	d.AdminNetworks, d.AdminLocked, d.Address = st.AdminNetworks, len(s.cfg.AdminNetworks) > 0, getRC(r).ip
	if d.AdminLocked {
		d.AdminNetworks = s.cfg.AdminNetworks
	}
	var err error
	if d.Update, err = s.svc.Update(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	d.Unused = -1
	if unused, err := s.svc.UnusedClients(r.Context(), &stored, time.Now()); err == nil && unused != nil {
		d.Unused = 0
		for _, u := range unused {
			if u.Noted > 0 {
				d.Unused++
			}
		}
	}
	d.Locks, d.BaseURL = s.svc.SMTPLocks(), s.cfg.BaseURL
	d.Securities = []string{mail.SecurityStartTLS, mail.SecurityTLS, mail.SecurityNone}
	if mc, err := s.svc.MailConfig(r.Context()); err != nil {
		d.MailErr = err.Error()
		// Show what is stored so it can be fixed.
		d.Mail = mail.Config{Host: st.SMTP.Host, Port: st.SMTP.Port, Username: st.SMTP.Username, From: st.SMTP.From,
			FromName: st.SMTP.FromName, Security: st.SMTP.Security}
	} else {
		d.PasswordSet = mc.Password != ""
		mc.Password = ""
		d.Mail, d.MailConfigured = mc, mc.Enabled()
	}
	d.mailEntered(r, &stored)
	var fwErr error
	d.ActiveFirewall, fwErr = s.svc.Firewall.Status()
	if fwErr != nil {
		d.FirewallErr = fwErr.Error()
	}
	p := &Page{Title: "settings.title", Active: "settings", Data: d, Errors: errs}
	if flash != "" {
		p.Flash, p.FlashKind = flash, "success"
	}
	s.render(w, r, status, "settings", p)
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	st, err := s.svc.Settings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.settingsPage(w, r, http.StatusOK, st, st, nil, "")
}

// settingsFromForm puts what was entered into st, the settings that are stored,
// and returns what is wrong with it. rt is how this request arrives.
func (s *Server) settingsFromForm(r *http.Request, rt *core.Routing, lang string, st *core.Settings) []string {
	if r.PostFormValue("version") != settingsVersion(*st) {
		return []string{"settings.err_changed"}
	}
	var errs []string
	atoi := func(name string, dst *int) {
		v := strings.TrimSpace(r.PostFormValue(name))
		if v == "" {
			*dst = 0
			return
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			errs = append(errs, name+" must be a number")
		}
		*dst = n
	}
	// Nothing is no number where it would mean something that nobody chose: 0
	// days delete the history, and 0 clients are none.
	need := func(name string, dst *int) {
		if strings.TrimSpace(r.PostFormValue(name)) == "" {
			errs = append(errs, name+" must be a number")
			return
		}
		atoi(name, dst)
	}
	had := *st
	st.Endpoint = r.PostFormValue("endpoint")
	atoi("listen_port", &st.ListenPort)
	st.Addresses = splitList(r.PostFormValue("addresses"))
	st.DNS = splitList(r.PostFormValue("dns"))
	atoi("mtu", &st.MTU)
	atoi("persistent_keepalive", &st.PersistentKeepalive)
	st.AllowedIPs = splitList(r.PostFormValue("allowed_ips"))
	st.RoutedNetworks = splitList(r.PostFormValue("routed_networks"))
	errs = append(errs, s.cutsOff(rt, st, &had, lang)...)
	st.FirewallBackend = r.PostFormValue("firewall_backend")
	st.WANInterface = strings.TrimSpace(r.PostFormValue("wan_interface"))
	st.NAT = r.PostFormValue("nat") == "on"
	st.ClientIsolation = r.PostFormValue("client_isolation") == "on"
	st.OpenListenPort = r.PostFormValue("open_listen_port") == "on"
	atoi("one_time_link_hours", &st.OneTimeLinkHours)
	st.DeviceKeysOnly = r.PostFormValue("device_keys_only") == "on"
	quota := int(st.DefaultUserQuota)
	need("default_user_quota", &quota)
	st.DefaultUserQuota = int64(quota)
	st.Gravatar = r.PostFormValue("gravatar") == "on"
	st.UpdateCheck = r.PostFormValue("update_check") == "on"
	need("audit_retention_days", &st.AuditRetentionDays)
	need("history_days", &st.HistoryDays)
	atoi("unused_days", &st.UnusedDays)
	atoi("unused_warn_days", &st.UnusedWarnDays)
	atoi("bandwidth_warn_percent", &st.BandwidthWarnPercent)
	if len(s.cfg.AdminNetworks) == 0 {
		st.AdminNetworks = splitList(r.PostFormValue("admin_networks"))
	}
	st.AdminNetworksOperators = r.PostFormValue("admin_networks_operators") == "on"
	if key := s.shutsOut(r, st, &had); key != "" {
		errs = append(errs, key)
	}
	st.Require2FARoles = nil
	for _, role := range r.PostForm["require_2fa"] {
		if rbac.ValidRole(role) {
			st.Require2FARoles = append(st.Require2FARoles, role)
		}
	}
	// Without passkeys on this site (see auth.NewPasskeys) the form has no
	// such field, and the stored rule is kept for when they are back; it
	// does not apply meanwhile.
	if s.passkeys != nil {
		st.RequirePasskeyRoles = nil
		for _, role := range r.PostForm["require_passkey"] {
			if rbac.ValidRole(role) {
				st.RequirePasskeyRoles = append(st.RequirePasskeyRoles, role)
			}
		}
		// Whoever makes the rule for their own role shows first that
		// passkeys work here: otherwise it could shut every administrator
		// out of this page.
		if u := getRC(r).user; st.RequiresPasskey(u.Role) && !had.RequiresPasskey(u.Role) && !s.usesPasskey(u) {
			errs = append(errs, "settings.err_own_passkey")
		}
	}
	if s.cfg.WireGuard.Implementation == "amneziawg" {
		atoi("awg_jc", &st.Amnezia.Jc)
		atoi("awg_jmin", &st.Amnezia.Jmin)
		atoi("awg_jmax", &st.Amnezia.Jmax)
		atoi("awg_s1", &st.Amnezia.S1)
		atoi("awg_s2", &st.Amnezia.S2)
		for i, dst := range []*uint32{&st.Amnezia.H1, &st.Amnezia.H2, &st.Amnezia.H3, &st.Amnezia.H4} {
			v := strings.TrimSpace(r.PostFormValue(fmt.Sprintf("awg_h%d", i+1)))
			if v == "" {
				*dst = 0
				continue
			}
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				errs = append(errs, fmt.Sprintf("H%d must be a 32-bit number", i+1))
			}
			*dst = uint32(n)
		}
	}
	return errs
}

func (s *Server) handleSettingsSave(w http.ResponseWriter, r *http.Request) {
	// Settings decide 2FA policy, firewalling and what clients connect to.
	if !s.requireRecentAuth(w, r, "/settings") {
		return
	}
	rt, lang := s.svc.Routing(r.Context(), adminAddrs(r), ""), s.i18n.Resolve(getRC(r).user.Language, r)
	var errs []string
	before, st, err := s.svc.UpdateSettings(r.Context(), func(st *core.Settings) error {
		if errs = s.settingsFromForm(r, rt, lang, st); len(errs) > 0 {
			return errFormInvalid
		}
		return nil
	})
	if err != nil && len(errs) == 0 {
		if errs = validationErrs(err); errs == nil {
			s.serverError(w, r, err)
			return
		}
	}
	if len(errs) > 0 {
		s.settingsPage(w, r, http.StatusUnprocessableEntity, before, st, errs, "")
		return
	}
	d := &auditDetails{}
	d.text(fmt.Sprintf("endpoint=%s port=%d firewall=%s nat=%t isolation=%t",
		st.Endpoint, st.ListenPort, st.FirewallBackend, st.NAT, st.ClientIsolation))
	d.fields(before, st)
	s.auditAll(r, "settings.updated", "server", d)
	// They are saved, and tried again, whether or not they work now.
	if err := s.svc.Sync(r.Context()); err != nil {
		s.settingsPage(w, r, http.StatusUnprocessableEntity, st, st, append([]string{"settings.not_applied"}, strings.Split(err.Error(), "\n")...), "")
		return
	}
	if errs := s.routeErrors(r); errs != nil && !slices.Equal(before.RoutedNetworks, st.RoutedNetworks) {
		s.settingsPage(w, r, http.StatusUnprocessableEntity, st, st, errs, "")
		return
	}
	redirect(w, r, "/settings?flash=flash.settings_saved")
}

// errFormInvalid ends saving a form with mistakes.
var errFormInvalid = errors.New("web: the form has mistakes")

// handleAmneziaRandomize fills in the form that is sent, and stores nothing.
func (s *Server) handleAmneziaRandomize(w http.ResponseWriter, r *http.Request) {
	st, err := s.svc.Settings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	stored := st
	rt, lang := s.svc.Routing(r.Context(), adminAddrs(r), ""), s.i18n.Resolve(getRC(r).user.Language, r)
	if errs := s.settingsFromForm(r, rt, lang, &st); errs != nil {
		s.settingsPage(w, r, http.StatusUnprocessableEntity, stored, st, errs, "")
		return
	}
	rnd := func(lo, hi int) int {
		b := secure.RandomBytes(4)
		v := int(uint32(b[0])<<24|uint32(b[1])<<16|uint32(b[2])<<8|uint32(b[3])) & 0x7fffffff
		return lo + v%(hi-lo+1)
	}
	a := wg.Amnezia{Jc: rnd(3, 10), Jmin: 50, Jmax: 1000, S1: rnd(15, 150)}
	for {
		a.S2 = rnd(15, 150)
		if a.S1+56 != a.S2 {
			break
		}
	}
	seen := map[uint32]bool{}
	for _, h := range []*uint32{&a.H1, &a.H2, &a.H3, &a.H4} {
		for {
			v := uint32(rnd(5, 2147483647))
			if !seen[v] {
				seen[v], *h = true, v
				break
			}
		}
	}
	st.Amnezia = a
	s.settingsPage(w, r, http.StatusOK, stored, st, nil, "flash.amnezia_generated")
}
