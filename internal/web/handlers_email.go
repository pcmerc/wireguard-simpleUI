package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// ---- self-service password reset ----

// resetAvailable reports whether "Forgot password?" is offered.
func (s *Server) resetAvailable(r *http.Request) bool {
	st := s.settings(r)
	return s.cfg.Auth.LocalLogin && st != nil && st.SelfServiceReset && s.svc.MailReady(r.Context())
}

func (s *Server) handleForgotPage(w http.ResponseWriter, r *http.Request) {
	if !s.resetAvailable(r) {
		s.notFound(w, r)
		return
	}
	s.render(w, r, http.StatusOK, "forgot", &Page{Title: "forgot.title", Data: map[string]any{}})
}

// handleForgot always answers with the same page and status, whether or not
// an account matched, and does the lookup and sending in the background so
// response timing reveals nothing either.
func (s *Server) handleForgot(w http.ResponseWriter, r *http.Request) {
	if !s.resetAvailable(r) {
		s.notFound(w, r)
		return
	}
	rc := getRC(r)
	// Cut without splitting a character and trimmed again after the cut,
	// as the sign-in name is.
	ident := strings.TrimSpace(truncateStr(strings.ToLower(strings.TrimSpace(r.PostFormValue("identifier"))), 254))
	if !s.resetIP.Allow(ipKey(rc.ip)) || !s.resetIdent.Allow(ident) {
		s.render(w, r, http.StatusTooManyRequests, "forgot", &Page{Title: "forgot.title", Errors: []string{"login.err_rate_limited"}, Data: map[string]any{}})
		return
	}
	if ident != "" {
		lang := s.i18n.Resolve("", r)
		ip := rc.ip
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
		go func() {
			defer cancel()
			s.processResetRequest(ctx, ident, lang, ip)
		}()
	}
	s.render(w, r, http.StatusOK, "forgot", &Page{Title: "forgot.title", Data: map[string]any{"Sent": true}})
}

func (s *Server) processResetRequest(ctx context.Context, ident, lang, ip string) {
	u, err := s.svc.Store.GetUserByUsername(ctx, core.NormalizeUsername(ident))
	if errors.Is(err, store.ErrNotFound) && core.ValidEmail(ident) {
		var matches []*store.User
		if matches, err = s.svc.Store.FindUsersByEmail(ctx, ident); err == nil && len(matches) == 1 {
			u = matches[0]
		} else if err == nil {
			err = store.ErrNotFound
		}
	}
	// Anyone can ask: recorded within the limits of failed sign-ins.
	if err != nil {
		detail := "no matching account"
		// PostgreSQL gives another error for a name that nobody can have.
		if !errors.Is(err, store.ErrNotFound) && plainText(ident) {
			s.log.Error("a password reset was requested, and the accounts cannot be read", "err", err)
			detail = "not sent (the accounts could not be read)"
		}
		s.auditLimited(ctx, nil, ip, "password.reset_requested", truncateStr(ident, 100), detail, "")
		return
	}
	detail := "email sent"
	if !s.svc.RequestPasswordReset(ctx, u, lang) {
		detail = "not sent (disabled, no email, SSO only, cooldown or email unavailable)"
	}
	s.auditLimited(ctx, nil, ip, "password.reset_requested", u.Username, detail, u.Username)
}

// ---- set password from an invitation or reset link (public) ----

func (s *Server) loadAccountToken(w http.ResponseWriter, r *http.Request) (*store.AccountToken, *store.User, bool) {
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if !s.accountIP.Allow(ipKey(getRC(r).ip)) {
		s.errorPage(w, r, http.StatusTooManyRequests, "error.rate_limited")
		return nil, nil, false
	}
	token := r.PathValue("token")
	if len(token) != 43 {
		s.errorPage(w, r, http.StatusNotFound, "account.invalid")
		return nil, nil, false
	}
	t, err := s.svc.Store.GetAccountToken(r.Context(), secure.HashToken(token), time.Now().Unix())
	var u *store.User
	if err == nil {
		u, err = s.svc.Store.GetUser(r.Context(), t.UserID)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err) // the link may well be valid
		return nil, nil, false
	}
	if err != nil || u.Disabled {
		s.errorPage(w, r, http.StatusNotFound, "account.invalid")
		return nil, nil, false
	}
	return t, u, true
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request, status int, t *store.AccountToken, u *store.User, errs []string) {
	title := "account.reset_title"
	if t.Purpose == store.TokenInvite {
		title = "account.invite_title"
	}
	s.render(w, r, status, "account", &Page{Title: title, Errors: errs, Data: map[string]any{
		"Username": u.Username, "Invite": t.Purpose == store.TokenInvite, "Expires": t.ExpiresAt, "Token": r.PathValue("token"),
	}})
}

// handleAccountPage shows the form. Viewing does not consume the link (mail
// scanners and link previews fetch it).
func (s *Server) handleAccountPage(w http.ResponseWriter, r *http.Request) {
	t, u, ok := s.loadAccountToken(w, r)
	if !ok {
		return
	}
	s.accountPage(w, r, http.StatusOK, t, u, nil)
}

func (s *Server) handleAccountSet(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t, u, ok := s.loadAccountToken(w, r)
	if !ok {
		return
	}
	pw, confirm := r.PostFormValue("new_password"), r.PostFormValue("confirm_password")
	if pw != confirm {
		s.accountPage(w, r, http.StatusUnprocessableEntity, t, u, []string{"password.err_mismatch"})
		return
	}
	if err := auth.CheckPasswordPolicy(pw, u.Username); err != nil {
		s.accountPage(w, r, http.StatusUnprocessableEntity, t, u, []string{err.Error()})
		return
	}
	h, err := auth.HashPassword(ctx, pw)
	if errors.Is(err, auth.ErrBusy) {
		s.accountPage(w, r, http.StatusServiceUnavailable, t, u, []string{"login.err_rate_limited"})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// The token is consumed and the password set in one transaction, and
	// only while the token is unused: of two concurrent submissions only
	// one wins, and a link in use does not set its password over an
	// administrator's reset (or an address change) that revoked it
	// meanwhile. Only the password is written: what an administrator
	// changed on the account meanwhile stays.
	if set, err := s.svc.Store.SetPasswordWithToken(ctx, t.TokenHash, u.ID, h, time.Now().Unix()); errors.Is(err, store.ErrNotFound) || (err == nil && !set) {
		s.errorPage(w, r, http.StatusGone, "account.invalid")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	// Whoever held the old password (or a session) was signed out, and
	// the account's other links revoked, with the password.
	s.svc.Audit(ctx, nil, getRC(r).ip, "password.set_via_link", u.Username, t.Purpose)
	if t.Purpose == store.TokenReset {
		// To the address as it is now or, if that cannot be read, was.
		now, err := s.svc.Store.GetUser(ctx, u.ID)
		if err == nil {
			u = now
		}
		if !errors.Is(err, store.ErrNotFound) {
			s.svc.NotifySecurity(ctx, u, core.NoticePasswordChanged, getRC(r).ip)
		}
	}
	http.Redirect(w, r, "/login?flash=flash.password_set", http.StatusSeeOther)
}

// ---- SMTP settings ----

func (s *Server) handleSMTPSave(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st, err := s.svc.Settings(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// Mail settings decide where password reset links go: require proof of
	// the administrator's password or second factor.
	if failed, handled := s.confirmChange(w, r, "/settings", "settings.err_reauth"); handled {
		return
	} else if failed != "" {
		s.auditUnconfirmed(r, "settings.smtp_failed", "smtp", "re-authentication failed", failed)
		s.settingsPage(w, r, http.StatusUnprocessableEntity, st, st, []string{failed}, "")
		return
	}
	port := 0
	if v := strings.TrimSpace(r.PostFormValue("smtp_port")); v != "" {
		if port, err = strconv.Atoi(v); err != nil {
			s.settingsPage(w, r, http.StatusUnprocessableEntity, st, st, []string{"SMTP port must be a number"}, "")
			return
		}
	}
	in := core.SMTPSettings{
		Host: r.PostFormValue("smtp_host"), Port: port, Username: r.PostFormValue("smtp_username"),
		From: r.PostFormValue("smtp_from"), FromName: r.PostFormValue("smtp_from_name"), Security: r.PostFormValue("smtp_security"),
	}
	hours, hoursErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("invite_link_hours")))
	days, daysErr := strconv.Atoi(strings.TrimSpace(r.PostFormValue("expiry_warning_days")))
	stale := false
	before, after, err := s.svc.UpdateSettings(ctx, func(st *core.Settings) error {
		if stale = r.PostFormValue("version") != mailVersion(*st); stale {
			return errFormInvalid
		}
		if err := s.svc.SetSMTP(st, in, r.PostFormValue("smtp_password"), r.PostFormValue("smtp_clear_password") == "on"); err != nil {
			return err
		}
		// Email behaviour settings live in the same form.
		if hoursErr == nil {
			st.InviteLinkHours = hours
		}
		if daysErr == nil {
			st.ExpiryWarningDays = days
		}
		st.SelfServiceReset = r.PostFormValue("self_service_reset") == "on"
		st.SecurityNotifications = r.PostFormValue("security_notifications") == "on"
		return nil
	})
	if stale {
		s.settingsPage(w, r, http.StatusUnprocessableEntity, before, before, []string{"settings.err_changed"}, "")
		return
	} else if errs := validationErrs(err); errs != nil {
		s.settingsPage(w, r, http.StatusUnprocessableEntity, before, after, errs, "")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	mc, _ := s.svc.MailConfig(ctx)
	d := &auditDetails{}
	d.text("host=" + mc.Host + " port=" + strconv.Itoa(mc.Port) + " security=" + mc.Security + " from=" + mc.From)
	d.fields(before, after)
	s.auditAll(r, "settings.smtp_updated", "smtp", d)
	redirect(w, r, "/settings?flash=flash.settings_saved#email")
}

func (s *Server) handleSMTPTest(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rc := getRC(r)
	st, err := s.svc.Settings(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if rc.user.Email == "" {
		s.settingsPage(w, r, http.StatusUnprocessableEntity, st, st, []string{"settings.err_test_no_email"}, "")
		return
	}
	// It would try what is stored, and the page show what was entered.
	if c, err := s.svc.MailConfig(ctx); err == nil && (&settingsData{Mail: c}).mailEntered(r, &st) {
		s.settingsPage(w, r, http.StatusUnprocessableEntity, st, st, []string{"settings.err_test_unsaved"}, "")
		return
	}
	if !s.mailSend.Allow("test:" + rc.user.ID) {
		s.settingsPage(w, r, http.StatusTooManyRequests, st, st, []string{"login.err_rate_limited"}, "")
		return
	}
	if err := s.svc.SendTestEmail(ctx, rc.user.Email, rc.user.Name(), s.i18n.Resolve(rc.user.Language, r)); err != nil {
		s.audit(r, "settings.smtp_test_failed", rc.user.Email, err.Error())
		msg := err.Error()
		if errors.Is(err, mail.ErrNotConfigured) {
			msg = "settings.err_mail_not_configured"
		}
		s.settingsPage(w, r, http.StatusBadGateway, st, st, []string{msg}, "")
		return
	}
	s.audit(r, "settings.smtp_test", rc.user.Email, "")
	s.settingsPage(w, r, http.StatusOK, st, st, nil, "flash.test_email_sent")
}
