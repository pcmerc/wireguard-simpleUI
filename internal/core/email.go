package core

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/i18n"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// ErrMailUnavailable is returned when an email cannot be sent because SMTP
// or the public base URL (needed for links) is not configured.
var ErrMailUnavailable = errors.New("email is not available: configure SMTP and base_url")

// ResetLinkTTL is the lifetime of a self-service password reset link.
const ResetLinkTTL = 30 * time.Minute

// ResetCooldown is the minimum time between two self-service reset emails
// for the same account (prevents mail bombing).
const ResetCooldown = 5 * time.Minute

const aadSMTPPassword = "settings:smtp_password"

// SMTPLocks reports which SMTP fields are set in the configuration file (or
// environment) and therefore cannot be changed in the UI.
type SMTPLocks struct {
	Host, Port, Username, Password, From, FromName, Security bool
}

// Any reports whether any field is locked.
func (l SMTPLocks) Any() bool {
	return l.Host || l.Port || l.Username || l.Password || l.From || l.FromName || l.Security
}

// SMTPLocks returns the locked SMTP fields.
func (svc *Service) SMTPLocks() SMTPLocks {
	c := svc.Cfg.SMTP
	return SMTPLocks{
		Host: c.Host != "", Port: c.Port != 0, Username: c.Username != "", Password: c.Password != "",
		From: c.From != "", FromName: c.FromName != "", Security: c.Security != "",
	}
}

// MailConfig returns the effective SMTP configuration: values from the
// configuration file win over values saved in the UI.
func (svc *Service) MailConfig(ctx context.Context) (mail.Config, error) {
	st, err := svc.Settings(ctx)
	if err != nil {
		return mail.Config{}, err
	}
	return svc.mailConfigFrom(st)
}

func (svc *Service) mailConfigFrom(st Settings) (mail.Config, error) {
	c, u := svc.Cfg.SMTP, st.SMTP
	pick := func(a, b string) string {
		if a != "" {
			return a
		}
		return b
	}
	mc := mail.Config{
		Host: pick(c.Host, u.Host), Username: pick(c.Username, u.Username),
		From: pick(c.From, u.From), FromName: pick(c.FromName, u.FromName), Security: pick(c.Security, u.Security),
		Port: c.Port,
	}
	if mc.Port == 0 {
		mc.Port = u.Port
	}
	switch {
	case c.Password != "":
		mc.Password = c.Password
	case u.Password != "":
		pw, err := svc.Box.OpenString(u.Password, aadSMTPPassword)
		if err != nil {
			return mail.Config{}, fmt.Errorf("core: cannot decrypt the SMTP password: %w", err)
		}
		mc.Password = pw
	}
	pool, err := svc.smtpRootCAs()
	if err != nil {
		return mail.Config{}, err
	}
	mc.RootCAs = pool
	if err := mc.Validate(); err != nil {
		return mail.Config{}, err
	}
	return mc, nil
}

func (svc *Service) smtpRootCAs() (*x509.CertPool, error) {
	svc.caOnce.Do(func() {
		if svc.Cfg.SMTP.CAFile == "" {
			return
		}
		pem, err := os.ReadFile(svc.Cfg.SMTP.CAFile)
		if err != nil {
			svc.caErr = fmt.Errorf("core: smtp.ca_file: %w", err)
			return
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			svc.caErr = errors.New("core: smtp.ca_file contains no PEM certificates")
			return
		}
		svc.caPool = pool
	})
	return svc.caPool, svc.caErr
}

// SetSMTP puts the UI-editable SMTP settings into st, for UpdateSettings.
// Locked fields keep their stored value. The password is replaced only when
// newPassword is not empty, and removed when clearPassword is set. Another
// server that is entered here does not get the one saved for the server before:
// it has to be entered again. A server that the configuration sets gets the
// saved one, whoever changes that. The resulting effective configuration must
// be valid.
func (svc *Service) SetSMTP(st *Settings, in SMTPSettings, newPassword string, clearPassword bool) error {
	l := svc.SMTPLocks()
	cur := st.SMTP
	keep := func(locked bool, dst *string, v string) {
		if !locked {
			*dst = strings.TrimSpace(v)
		}
	}
	keep(l.Host, &cur.Host, in.Host)
	keep(l.Username, &cur.Username, in.Username)
	keep(l.From, &cur.From, in.From)
	keep(l.FromName, &cur.FromName, in.FromName)
	keep(l.Security, &cur.Security, in.Security)
	if !l.Port {
		cur.Port = in.Port
	}
	moved := cur.Password != "" && cur.Host != "" && !strings.EqualFold(cur.Host, st.SMTP.Host)
	if l.Password && moved {
		cur.Password = "" // of the server before; the configuration's is used
	} else if !l.Password {
		switch {
		case newPassword != "":
			if strings.ContainsAny(newPassword, "\r\n") || len(newPassword) > 512 {
				return &ValidationError{Errs: []string{"SMTP password is invalid"}}
			}
			sealed, err := svc.Box.SealString(newPassword, aadSMTPPassword)
			if err != nil {
				return err
			}
			cur.Password = sealed
		case clearPassword:
			cur.Password = ""
		case moved:
			return &ValidationError{Errs: []string{"settings.err_smtp_password_again"}}
		}
	}
	name, ok := CleanText(cur.FromName, 128)
	if !ok {
		return &ValidationError{Errs: []string{"SMTP sender name is invalid"}}
	}
	cur.FromName = name
	st.SMTP = cur
	if _, err := svc.mailConfigFrom(*st); err != nil {
		return &ValidationError{Errs: []string{err.Error()}}
	}
	return nil
}

// MailConfigured reports whether SMTP is configured.
func (svc *Service) MailConfigured(ctx context.Context) bool {
	return svc.Mailer != nil && svc.Mailer.Configured(ctx)
}

// MailReady reports whether emails containing links can be sent. Links are
// only ever built from the configured base_url, never from the request's
// Host header, which an attacker controls (password reset poisoning).
func (svc *Service) MailReady(ctx context.Context) bool {
	return svc.Cfg.BaseURL != "" && svc.MailConfigured(ctx)
}

// ---- message composition ----

func (svc *Service) tr(lang, key string, args ...any) string {
	if svc.I18n == nil {
		return key
	}
	return svc.I18n.T(lang, key, args...)
}

// LangFor returns the language for emails to u.
func (svc *Service) LangFor(u *store.User, fallback string) string {
	if svc.I18n != nil {
		if u != nil && svc.I18n.Has(u.Language) {
			return u.Language
		}
		if svc.I18n.Has(fallback) {
			return fallback
		}
	}
	return i18n.Fallback
}

func mailTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

func (svc *Service) compose(lang, to, toName, subject string, paragraphs ...string) mail.Message {
	var b strings.Builder
	if toName != "" {
		b.WriteString(svc.tr(lang, "mail.greeting", toName))
		b.WriteString("\n\n")
	}
	b.WriteString(strings.Join(paragraphs, "\n\n"))
	b.WriteString("\n\n-- \nwireguard-simpleUI")
	if svc.Cfg.BaseURL != "" {
		b.WriteString("\n" + svc.Cfg.BaseURL)
	}
	b.WriteString("\n")
	return mail.Message{To: to, ToName: toName, Subject: subject, Body: b.String()}
}

func (svc *Service) enqueue(ctx context.Context, m mail.Message) error {
	if svc.Mailer == nil || !svc.Mailer.Enqueue(ctx, m) {
		return ErrMailUnavailable
	}
	return nil
}

// SendTestEmail synchronously sends a test message to `to`.
func (svc *Service) SendTestEmail(ctx context.Context, to, toName, lang string) error {
	if svc.Mailer == nil {
		return ErrMailUnavailable
	}
	m := svc.compose(lang, to, toName, svc.tr(lang, "mail.test.subject"), svc.tr(lang, "mail.test.body"))
	return svc.Mailer.SendNow(ctx, m)
}

// ---- account links ----

// IssueAccountToken creates a single-use token that lets u set a password,
// for a link mailed to u.Email. Any earlier unused token of u stops working.
// It returns store.ErrUserChanged when the account changed since u was read
// (its address or password, or a disable; see store.CreateAccountToken),
// and store.ErrCooldown when cooldown is set and u's newest link is younger.
func (svc *Service) IssueAccountToken(ctx context.Context, u *store.User, purpose, createdBy string, ttl, cooldown time.Duration) (string, time.Time, error) {
	token := secure.RandomToken(32)
	exp := time.Now().Add(ttl)
	err := svc.Store.CreateAccountToken(ctx, &store.AccountToken{
		TokenHash: secure.HashToken(token), UserID: u.ID, Purpose: purpose, CreatedBy: createdBy, ExpiresAt: exp.Unix(),
	}, store.LinkFor{Email: u.Email, Cooldown: int64(cooldown / time.Second)})
	return token, exp, err
}

// SendAccountLink emails u a link to set their password: an invitation when
// the account has no password yet, otherwise an administrator initiated
// reset. by is the administrator sending it.
func (svc *Service) SendAccountLink(ctx context.Context, u, by *store.User, lang string) (time.Time, error) {
	if !svc.MailReady(ctx) || u.Email == "" || u.Disabled {
		return time.Time{}, ErrMailUnavailable
	}
	st, err := svc.Settings(ctx)
	if err != nil {
		return time.Time{}, err
	}
	purpose := store.TokenInvite
	if u.PasswordHash != "" {
		purpose = store.TokenReset
	}
	token, exp, err := svc.IssueAccountToken(ctx, u, purpose, by.ID, time.Duration(st.InviteLinkHours)*time.Hour, 0)
	if err != nil {
		return time.Time{}, err
	}
	lang = svc.LangFor(u, lang)
	link := svc.Cfg.BaseURL + "/account/" + token
	var m mail.Message
	if purpose == store.TokenInvite {
		m = svc.compose(lang, u.Email, greetingName(u), svc.tr(lang, "mail.invite.subject"),
			svc.tr(lang, "mail.invite.body", by.Name(), svc.Cfg.BaseURL, u.Username),
			svc.tr(lang, "mail.link_valid", mailTime(exp)), link, svc.tr(lang, "mail.link_once"))
	} else {
		m = svc.compose(lang, u.Email, greetingName(u), svc.tr(lang, "mail.reset.subject"),
			svc.tr(lang, "mail.reset.body_admin", by.Name(), u.Username),
			svc.tr(lang, "mail.link_valid", mailTime(exp)), link, svc.tr(lang, "mail.link_once"))
	}
	return exp, svc.enqueue(ctx, m)
}

// RequestPasswordReset handles a self-service reset request for u. It
// silently does nothing when a reset is not possible, so the caller can
// always show the same response. It reports whether an email was queued.
func (svc *Service) RequestPasswordReset(ctx context.Context, u *store.User, lang string) bool {
	st, err := svc.Settings(ctx)
	if err != nil || !st.SelfServiceReset || !svc.MailReady(ctx) {
		return false
	}
	// SSO-only accounts never had a password; resetting must not add one.
	if u.Disabled || u.Email == "" || u.PasswordHash == "" {
		return false
	}
	// A cheap first check; the one that counts is made with the token
	// (IssueAccountToken), as are the address, the password and the disable,
	// which may have changed since u was read.
	if last, err := svc.Store.LatestAccountToken(ctx, u.ID); err != nil || time.Since(time.Unix(last, 0)) < ResetCooldown {
		return false
	}
	token, exp, err := svc.IssueAccountToken(ctx, u, store.TokenReset, "", ResetLinkTTL, ResetCooldown)
	switch {
	case errors.Is(err, store.ErrCooldown), errors.Is(err, store.ErrUserChanged), errors.Is(err, store.ErrNotFound):
		return false
	case err != nil:
		svc.Log.Error("creating password reset token failed", "err", err)
		return false
	}
	lang = svc.LangFor(u, lang)
	m := svc.compose(lang, u.Email, greetingName(u), svc.tr(lang, "mail.reset.subject"),
		svc.tr(lang, "mail.reset.body", u.Username),
		svc.tr(lang, "mail.link_valid", mailTime(exp)), svc.Cfg.BaseURL+"/account/"+token,
		svc.tr(lang, "mail.link_once"), svc.tr(lang, "mail.reset.ignore"))
	return svc.enqueue(ctx, m) == nil
}

// SendClientLink creates a one-time link for c, as CreateOneTimeLink does,
// and emails it to the client's address, recorded as client.link_emailed
// with the link. The configuration itself is never emailed.
func (svc *Service) SendClientLink(ctx context.Context, c *store.Client, setup bool, by *store.User, ip, lang string) error {
	if !svc.MailReady(ctx) || c.Email == "" {
		return ErrMailUnavailable
	}
	// Recorded with the link, before the mail is sent.
	link, err := svc.createOneTimeLink(ctx, c, setup, by, ip, "client.link_emailed", "to "+c.Email+"; ")
	if err != nil {
		return err
	}
	if c.OwnerID != "" {
		if owner, err := svc.Store.GetUser(ctx, c.OwnerID); err == nil && mail.SameAddress(owner.Email, c.Email) {
			lang = svc.LangFor(owner, lang)
		}
	}
	body, then := "mail.link.body", "mail.link.import"
	if link.Setup {
		body, then = "mail.link.setup_body", "mail.link.setup_import"
	}
	m := svc.compose(lang, c.Email, "", svc.tr(lang, "mail.link.subject", c.Name),
		svc.tr(lang, body, by.Name(), c.Name),
		svc.tr(lang, "mail.link_valid", mailTime(link.Expires)), svc.Cfg.BaseURL+"/l/"+link.Token,
		svc.tr(lang, then))
	if err := svc.enqueue(ctx, m); err != nil {
		// Do not leave a working link behind that nobody received; the
		// client's other links stay.
		if derr := svc.Store.DeleteOneTimeLink(ctx, secure.HashToken(link.Token)); derr != nil {
			svc.Log.Error("removing a one-time link whose email could not be sent failed", "client", c.Name, "err", derr)
		} else {
			svc.Audit(ctx, by, ip, "client.links_revoked", c.Name, "the email with the link could not be sent; only that link was revoked")
		}
		return err
	}
	return nil
}

// ---- security notifications ----

// Security notification events (translation keys mail.security.<event>).
const (
	NoticePasswordChanged    = "password_changed"
	NoticePasswordResetAdmin = "password_reset_admin"
	Notice2FAEnabled         = "2fa_enabled"
	Notice2FADisabled        = "2fa_disabled"
	Notice2FAReset           = "2fa_reset"
	NoticePasskeyAdded       = "passkey_added"
	NoticePasskeyRemoved     = "passkey_removed"
	NoticeEmailChanged       = "email_changed"  // to an address it names
	NoticeEmailReplaced      = "email_replaced" // or removed
	NoticeLocked             = "locked"
	NoticeSSOLinked          = "sso_linked"
)

// Limits of the notices about one account, so that a user can neither send
// mail to others with them nor fill the queue: to an address that nobody
// confirmed, which can be anyone's, few are sent.
const (
	noticesPerHour           = 30
	unconfirmedNoticesPerDay = 10
	unconfirmedLockedPerDay  = 3 // that the account was locked
	// unconfirmedClientsPerDay is how many emails about their clients: they
	// must not use up those about the security of the account.
	unconfirmedClientsPerDay = 10
	// unconfirmedAddressPerDay is how many go to an address that the owners
	// of disabled accounts wrote down for their clients, for all of them.
	unconfirmedAddressPerDay = 30
)

type noticeLimits struct {
	once                                             sync.Once
	confirmed, unconfirmed, locked, clients, address *auth.RateLimiter
}

func (l *noticeLimits) init() {
	l.once.Do(func() {
		l.confirmed = auth.NewRateLimiterPer(noticesPerHour, time.Hour)
		l.unconfirmed = auth.NewRateLimiterPer(unconfirmedNoticesPerDay, 24*time.Hour)
		l.locked = auth.NewRateLimiterPer(unconfirmedLockedPerDay, 24*time.Hour)
		l.clients = auth.NewRateLimiterPer(unconfirmedClientsPerDay, 24*time.Hour)
		l.address = auth.NewRateLimiterPer(unconfirmedAddressPerDay, 24*time.Hour)
	})
}

// allowClient reports whether r can be sent another email about their clients
// or what these moved. giveBack is for when it was not sent.
func (l *noticeLimits) allowClient(r recipient) (giveBack func(), ok bool) {
	l.init()
	if r.few == "" {
		return func() {}, true
	}
	if !l.clients.Allow(r.few) {
		return nil, false
	}
	if r.shared && !l.address.Allow(r.to) {
		l.clients.GiveBack(r.few)
		return nil, false
	}
	return func() {
		l.clients.GiveBack(r.few)
		if r.shared {
			l.address.GiveBack(r.to)
		}
	}, true
}

func (l *noticeLimits) allow(u *store.User, event string) bool {
	l.init()
	switch {
	case event == NoticeLocked:
		// Anyone who knows the username can cause these: they must not use
		// up what is for the changes of the account. For a confirmed address
		// they are limited to one an hour, where they are sent.
		return u.EmailVerified || l.locked.Allow(u.ID)
	case !l.confirmed.Allow(u.ID):
		return false
	}
	return u.EmailVerified || l.unconfirmed.Allow(u.ID)
}

// greetingName is the name an email to u begins with. The display name is
// text of their own, and not for an address that may be someone else's.
func greetingName(u *store.User) string {
	if u.EmailVerified {
		return u.Name()
	}
	return u.Username
}

// NotifySecurity tells u, at u.Email, about a security relevant change of
// their account, made from ip ("" when someone else made it: where
// administrators work is not for others to know). It is best effort and never
// blocks.
func (svc *Service) NotifySecurity(ctx context.Context, u *store.User, event, ip string, args ...any) {
	if u.Email == "" || !svc.MailConfigured(ctx) {
		return
	}
	st, err := svc.Settings(ctx)
	if err != nil || !st.SecurityNotifications {
		return
	}
	if !svc.notices.allow(u, event) {
		svc.Log.Warn("security notification not sent: too many about this account", "event", event, "user", u.Username)
		return
	}
	if ip == "" {
		ip = "-"
	}
	lang := svc.LangFor(u, "")
	m := svc.compose(lang, u.Email, greetingName(u), svc.tr(lang, "mail.security.subject"),
		svc.tr(lang, "mail.security."+event, args...),
		svc.tr(lang, "mail.security.details", u.Username, mailTime(time.Now()), ip),
		svc.tr(lang, "mail.security.not_you"))
	if err := svc.enqueue(ctx, m); err != nil {
		svc.Log.Warn("security notification not sent", "event", event, "err", err)
	}
}

// NormalizeEmail trims and lower-cases an email address entered in a form
// and reports whether it is a valid one (an empty address is valid). It
// refuses an address whose lower-cased spelling is another mailbox's, such as
// "ceo@fİntech.example" (see mail.NormalizeAddress).
func NormalizeEmail(s string) (string, bool) {
	e, ok := mail.NormalizeAddress(s)
	return e, ok && (e == "" || ValidEmail(e))
}

// MaskEmail shortens the local part of an address ("a***@example.com").
func MaskEmail(addr string) string {
	i := strings.LastIndex(addr, "@")
	if i < 1 {
		return "***"
	}
	return addr[:1] + "***" + addr[i:]
}

// ---- emails about clients ----

// recipient is whom to write about a client or a user.
type recipient struct {
	to         string // "": nobody
	name, lang string
	about      string // what to call whom it is about
	// few is by whom, or what, emails are counted of which there are few a
	// day: to an address that nobody confirmed. "": they are not.
	few string
	// shared says that others may have written down the same address: their
	// emails to it are counted together too.
	shared bool
}

// ownerRecipient returns how to write to u about what is called about.
func (svc *Service) ownerRecipient(u *store.User, about string) recipient {
	r := recipient{to: u.Email, name: greetingName(u), lang: svc.LangFor(u, ""), about: about}
	if !u.EmailVerified {
		r.few = u.ID
	}
	return r
}

// clientRecipient returns whom to write about the client c: its owner or,
// without one, its own address. Its owner chooses that address and the name
// of the client. So that they cannot have the server write to others, the
// client's own address is used only for an owner who may send emails to
// any address, and an address nobody confirmed is not sent the name.
func (svc *Service) clientRecipient(ctx context.Context, c *store.Client) (recipient, error) {
	own := recipient{to: c.Email, lang: i18n.Fallback, about: c.Name}
	if c.OwnerID == "" {
		return own, nil
	}
	owner, err := svc.Store.GetUser(ctx, c.OwnerID)
	if err != nil {
		return recipient{}, err
	}
	address := "VPN"
	if len(c.Addresses) > 0 {
		address, _, _ = strings.Cut(c.Addresses[0], "/")
	}
	switch {
	case owner.Disabled:
		// The client is kept without them. They cannot change the address
		// any more, but may have before, for many clients.
		own.about, own.few, own.shared = address, owner.ID+" to "+c.Email, true
		return own, nil
	case owner.Email == "":
		groups, err := svc.Store.UserGroupIDs(ctx, owner.ID)
		if err != nil {
			return recipient{}, err
		}
		if !(rbac.Subject{UserID: owner.ID, Role: owner.Role, GroupIDs: groups}).CanOnClient(rbac.ClientsState, c) {
			return recipient{}, nil
		}
		return own, nil
	case !owner.EmailVerified:
		return svc.ownerRecipient(owner, address), nil
	}
	return svc.ownerRecipient(owner, c.Name), nil
}

// enqueueAbout sends m, which is about the clients of r, or what they moved.
func (svc *Service) enqueueAbout(ctx context.Context, r recipient, m mail.Message) error {
	giveBack, ok := svc.notices.allowClient(r)
	if !ok {
		return errors.New("too many emails to an address that nobody confirmed")
	}
	err := svc.enqueue(ctx, m)
	if err != nil {
		giveBack()
	}
	return err
}

// enqueueOnce is enqueueAbout for an email that is sent once: (kind, ref) says
// which. One that could not be queued is tried again the next time.
func (svc *Service) enqueueOnce(ctx context.Context, kind, ref string, r recipient, m mail.Message) error {
	first, err := svc.Store.MarkNotified(ctx, kind, ref)
	if err != nil || !first {
		return err
	}
	if err = svc.enqueueAbout(ctx, r, m); err != nil {
		_ = svc.Store.ForgetNotified(ctx, kind, ref)
	}
	return err
}

// ---- expiry warnings ----

// expiryWarnings emails the owner (or, without an owner, the client
// address) of every client that expires within the warning window. Each
// expiry date is announced once. A client that is cut off already, as its
// owner's account is disabled, is left out.
func (svc *Service) expiryWarnings(ctx context.Context) {
	if !svc.MailConfigured(ctx) {
		return
	}
	st, err := svc.Settings(ctx)
	if err != nil || st.ExpiryWarningDays <= 0 {
		return
	}
	clients, a, err := svc.clientAssignments(ctx, true)
	if err != nil {
		return
	}
	now := time.Now()
	horizon := now.Add(time.Duration(st.ExpiryWarningDays) * 24 * time.Hour).Unix()
	for _, c := range clients {
		if !c.Enabled || c.ExpiresAt == 0 || c.ExpiresAt <= now.Unix() || c.ExpiresAt > horizon || a.access.OwnerOff(c) {
			continue
		}
		r, err := svc.clientRecipient(ctx, c)
		if err != nil || r.to == "" {
			continue
		}
		exp := time.Unix(c.ExpiresAt, 0)
		m := svc.compose(r.lang, r.to, r.name, svc.tr(r.lang, "mail.expiry.subject", r.about),
			svc.tr(r.lang, "mail.expiry.body", r.about, mailTime(exp)), svc.tr(r.lang, "mail.expiry.extend"))
		if err := svc.enqueueOnce(ctx, "expiry", fmt.Sprintf("%s:%d", c.ID, c.ExpiresAt), r, m); err != nil {
			svc.Log.Warn("expiry warning not sent yet", "client", c.ID, "err", err)
		}
	}
}
