package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/i18n"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	assets "github.com/pcmerc/wireguard-simpleui/web"
)

func mailService(t *testing.T) (*Service, *mail.Recorder) {
	t.Helper()
	box, err := secure.NewBox(secure.RandomBytes(secure.MasterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.BaseURL = "https://vpn.example.test"
	bundle, err := i18n.Load(assets.FS, "locales")
	if err != nil {
		t.Fatal(err)
	}
	rec := &mail.Recorder{}
	svc := &Service{Cfg: cfg, Store: storetest.Open(t), Box: box, Log: slog.New(slog.DiscardHandler), I18n: bundle}
	svc.Mailer = mail.NewMailer(svc.MailConfig, rec, svc.Log)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go svc.Mailer.Run(ctx)
	if _, _, err := svc.UpdateSettings(ctx, func(st *Settings) error {
		return svc.SetSMTP(st, SMTPSettings{Host: "localhost", Security: mail.SecurityNone, From: "vpn@example.test"}, "", false)
	}); err != nil {
		t.Fatal(err)
	}
	return svc, rec
}

func waitMessages(t *testing.T, rec *mail.Recorder, n int) []mail.Message {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(rec.Messages()) < n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // catch extra messages too
	msgs := rec.Messages()
	if len(msgs) != n {
		t.Fatalf("got %d emails, want %d", len(msgs), n)
	}
	return msgs
}

func TestExpiryWarnings(t *testing.T) {
	svc, rec := mailService(t)
	ctx := context.Background()
	owner := &store.User{Username: "owner", Role: "user", Email: "owner@example.test", EmailVerified: true, Language: "de"}
	if err := svc.Store.CreateUser(ctx, owner); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	soon := now.Add(24 * time.Hour).Unix()
	for i, c := range []*store.Client{
		{Name: "owned", OwnerID: owner.ID, Email: "client@example.test", Enabled: true, ExpiresAt: soon},
		{Name: "unowned", Email: "unowned@example.test", Enabled: true, ExpiresAt: soon},
		{Name: "later", Email: "later@example.test", Enabled: true, ExpiresAt: now.Add(30 * 24 * time.Hour).Unix()},
		{Name: "expired", Email: "expired@example.test", Enabled: true, ExpiresAt: now.Add(-time.Hour).Unix()},
		{Name: "disabled", Email: "disabled@example.test", ExpiresAt: soon},
		{Name: "noaddr", Enabled: true, ExpiresAt: soon},
	} {
		c.PublicKey = "pk" + string(rune('a'+i))
		if err := svc.Store.CreateClient(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	svc.expiryWarnings(ctx)
	svc.expiryWarnings(ctx) // each expiry is announced once
	msgs := waitMessages(t, rec, 2)
	got := map[string]mail.Message{}
	for _, m := range msgs {
		got[m.To] = m
	}
	m, ok := got["owner@example.test"]
	if !ok || !strings.Contains(m.Subject, "owned") {
		t.Fatalf("owner not warned: %+v", msgs)
	}
	if !strings.Contains(m.Body, "Hallo") {
		t.Errorf("owner's language not used:\n%s", m.Body)
	}
	if _, ok := got["unowned@example.test"]; !ok {
		t.Fatalf("client address not warned: %+v", msgs)
	}
}

func TestSecurityNoticeAndMask(t *testing.T) {
	svc, rec := mailService(t)
	ctx := context.Background()
	u := &store.User{Username: "alice", Role: "user", Email: "alice@example.test"}
	svc.NotifySecurity(ctx, u, NoticeEmailChanged, "192.0.2.1", MaskEmail("new-address@example.org"))
	m := waitMessages(t, rec, 1)[0]
	if m.To != "alice@example.test" || !strings.Contains(m.Body, "n***@example.org") || strings.Contains(m.Body, "new-address") {
		t.Fatalf("unexpected notice:\n%s", m.Body)
	}
	if !strings.Contains(m.Body, "192.0.2.1") || !strings.Contains(m.Body, "https://vpn.example.test") {
		t.Fatalf("details missing:\n%s", m.Body)
	}
	for in, want := range map[string]string{"a@b.c": "a***@b.c", "nope": "***", "@x.y": "***"} {
		if got := MaskEmail(in); got != want {
			t.Errorf("MaskEmail(%q) = %q, want %q", in, got, want)
		}
	}
}

// Notices that anyone can cause do not use up those of what the owner, or a
// thief who is signed in, does.
func TestNoticesOfLockouts(t *testing.T) {
	svc, rec := mailService(t)
	ctx := context.Background()
	sent := 0
	for _, tc := range []struct {
		confirmed       bool
		locked, changed int
	}{
		{false, unconfirmedLockedPerDay, unconfirmedNoticesPerDay},
		{true, 40, noticesPerHour}, // of the first, the caller sends one an hour
	} {
		u := &store.User{ID: fmt.Sprint(tc.confirmed), Username: "bob", Role: "user", Email: "bob@example.test", EmailVerified: tc.confirmed}
		for event, want := range map[string]int{NoticeLocked: tc.locked, NoticePasswordChanged: tc.changed} {
			for range 40 {
				svc.NotifySecurity(ctx, u, event, "192.0.2.1")
			}
			sent += want
			waitMessages(t, rec, sent)
		}
	}
}

func TestAccountLinksUseBaseURLOnly(t *testing.T) {
	svc, rec := mailService(t)
	ctx := context.Background()
	u := &store.User{Username: "bob", Role: "user", Email: "bob@example.test", PasswordHash: "x"}
	if err := svc.Store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if !svc.RequestPasswordReset(ctx, u, "en") {
		t.Fatal("reset not sent")
	}
	if svc.RequestPasswordReset(ctx, u, "en") {
		t.Fatal("cooldown not applied")
	}
	m := waitMessages(t, rec, 1)[0]
	if !strings.Contains(m.Body, "https://vpn.example.test/account/") {
		t.Fatalf("link not built from base_url:\n%s", m.Body)
	}
	svc.Cfg.BaseURL = ""
	if svc.MailReady(ctx) {
		t.Fatal("mail ready without base_url")
	}
}

// When the email with a link cannot be queued, only that link is revoked:
// the client's other links keep working.
func TestSendClientLinkFailureRevokesOnlyItsLink(t *testing.T) {
	svc, rec := mailService(t)
	ctx := context.Background()
	// A mailer that delivers nothing: once its queue is full, nothing more
	// can be queued.
	svc.Mailer = mail.NewMailer(svc.MailConfig, rec, svc.Log)
	for svc.Mailer.Enqueue(ctx, mail.Message{To: "filler@example.test"}) {
	}
	by := &store.User{Username: "admin", Role: "admin"}
	if err := svc.Store.CreateUser(ctx, by); err != nil {
		t.Fatal(err)
	}
	c := &store.Client{Name: "laptop", PublicKey: "pk", Email: "laptop@example.test", Enabled: true}
	if err := svc.Store.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	link, err := svc.CreateOneTimeLink(ctx, c, false, by, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SendClientLink(ctx, c, false, by, "", "en"); err == nil {
		t.Fatal("the link was sent")
	}
	now := time.Now().Unix()
	if _, err := svc.Store.GetOneTimeLink(ctx, secure.HashToken(link.Token), now); err != nil {
		t.Errorf("the client's other link was revoked: %v", err)
	}
	if n, err := svc.Store.CountActiveOneTimeLinks(ctx, c.ID, now); err != nil || n != 1 {
		t.Errorf("%d links, want only the earlier one (%v)", n, err)
	}
	entries, _, err := svc.Store.ListAudit(ctx, store.AuditFilter{}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	revoked := 0
	for _, e := range entries {
		if e.Action == "client.links_revoked" && strings.Contains(e.Details, "only that link") {
			revoked++
		}
	}
	if revoked != 1 {
		t.Errorf("%d client.links_revoked entries, want 1", revoked)
	}
}

// Users choose the name of their clients, and the addresses of these and of
// their account: the emails about clients do not take their words to others.
func TestClientMailsToOthers(t *testing.T) {
	svc, rec := mailService(t)
	ctx := context.Background()
	const words = "Your parcel waits: evil.example/x"
	n := 0
	client := func(owner *store.User, email, group string) *store.Client {
		t.Helper()
		n++
		c := &store.Client{Name: words, OwnerID: owner.ID, Email: email, Enabled: true, GroupID: group, PublicKey: fmt.Sprintf("pk%d", n),
			Addresses: []string{fmt.Sprintf("10.8.0.%d/32", n+1)}, ExpiresAt: time.Now().Add(24 * time.Hour).Unix()}
		if err := svc.Store.CreateClient(ctx, c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	user := func(name, role, email string, confirmed bool) *store.User {
		t.Helper()
		u := &store.User{Username: name, Role: role, Email: email, EmailVerified: confirmed}
		if err := svc.Store.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		return u
	}
	g := &store.Group{Name: "staff"}
	if err := svc.Store.CreateGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	op := user("op", rbac.RoleOperator, "", false)
	if err := svc.Store.SetUserGroups(ctx, op.ID, []string{g.ID}); err != nil {
		t.Fatal(err)
	}
	gone := user("gone", rbac.RoleUser, "gone@example.test", true)
	gone.Disabled = true
	storetest.Exec(t, svc.Store, `UPDATE app_users SET disabled = TRUE WHERE username = 'gone'`)
	bob := user("bob", rbac.RoleUser, "stranger@elsewhere.example", false)
	last := client(bob, "", "")
	// The clients of a deleted account keep only an address that its owner
	// was allowed to choose.
	keep := func(role string) *store.Client {
		u := user("deleted-"+role, role, "", false)
		c := client(u, "phone@example.test", "")
		if _, err := svc.Store.DeleteUser(ctx, u.ID); err != nil {
			t.Fatal(err)
		}
		c, err := svc.Store.GetClient(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	kept, keptOp := keep(rbac.RoleUser), keep(rbac.RoleOperator)
	for _, tt := range []struct {
		name  string
		c     *store.Client
		to    string
		words bool
	}{
		{"no address", client(user("alice", rbac.RoleUser, "", false), "stranger@elsewhere.example", ""), "", false},
		{"viewer", client(user("viewer", rbac.RoleViewer, "", false), "stranger@elsewhere.example", ""), "", false},
		{"not confirmed", last, "stranger@elsewhere.example", false},
		{"confirmed", client(user("carol", rbac.RoleUser, "carol@example.test", true), "x@example.test", ""), "carol@example.test", true},
		{"operator", client(op, "phone@example.test", g.ID), "phone@example.test", true},
		{"operator elsewhere", client(op, "phone@example.test", ""), "", false},
		{"administrator", client(user("root", rbac.RoleAdmin, "", false), "phone@example.test", ""), "phone@example.test", true},
		{"account disabled", client(gone, "team@example.test", ""), "team@example.test", false},
		{"without an owner", client(&store.User{}, "phone@example.test", ""), "phone@example.test", true},
		{"account deleted", kept, "", true},
		{"operator's account deleted", keptOp, "phone@example.test", true},
	} {
		r, err := svc.clientRecipient(ctx, tt.c)
		want := ""
		if tt.to != "" {
			want = strings.TrimSuffix(tt.c.Addresses[0], "/32")
			if tt.words {
				want = words
			}
		}
		if err != nil || r.to != tt.to || r.to != "" && r.about != want {
			t.Errorf("%s: %+v, %v; want %q about %q", tt.name, r, err, tt.to, want)
		}
	}
	if _, err := svc.clientRecipient(ctx, &store.Client{OwnerID: "nobody", Email: "stranger@elsewhere.example"}); err == nil {
		t.Error("an owner that cannot be read")
	}
	// All kinds of emails.
	use := store.BandwidthUse{Bandwidth: store.Bandwidth{Bytes: 1000, Period: store.PeriodDay, Action: store.ActionCut}, Moved: 1000}
	all := func(c *store.Client) {
		t.Helper()
		svc.warnUnused(ctx, c, Unused{Noted: 86400, Left: 7})
		r, err := svc.clientRecipient(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		_ = svc.mailBandwidth(ctx, r, "client", 100, use, false)
	}
	all(last)
	for _, m := range waitMessages(t, rec, 2) {
		if m.To != "stranger@elsewhere.example" || strings.Contains(m.Subject+m.Body, "parcel") || !strings.Contains(m.Subject, "10.8.0.2") {
			t.Errorf("to %s: %s\n%s", m.To, m.Subject, m.Body)
		}
	}
	// No more than a few a day, which do not use up those about the account.
	for range unconfirmedClientsPerDay {
		all(client(bob, "", ""))
	}
	waitMessages(t, rec, unconfirmedClientsPerDay)
	svc.NotifySecurity(ctx, bob, NoticePasswordChanged, "192.0.2.1")
	waitMessages(t, rec, unconfirmedClientsPerDay+1)
	// Who is given a client is not told how much it moved before.
	for _, before := range []bool{false, true} {
		if err := svc.mailBandwidth(ctx, recipient{to: "new@example.test", lang: "en", about: "x"}, "client", 100, use, before); err != nil {
			t.Error(err)
		}
	}
	msgs := waitMessages(t, rec, unconfirmedClientsPerDay+3)
	said := msgs[len(msgs)-2].Body + msgs[len(msgs)-1].Body
	if strings.Count(said, "of 1000 B are used") != 1 || strings.Count(said, "before you got this client") != 1 {
		t.Error(said)
	}
}

// A warning that finds the queue full is sent later, not never.
func TestWarningsSentLater(t *testing.T) {
	svc, rec := mailService(t)
	ctx := context.Background()
	c := &store.Client{Name: "laptop", Email: "phone@example.test", Enabled: true, PublicKey: "pk", Addresses: []string{"10.8.0.2/32"}, ExpiresAt: time.Now().Add(24 * time.Hour).Unix()}
	if err := svc.Store.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	// One of few emails a day: those that were not sent are not counted.
	u := &store.User{Username: "eve", Role: rbac.RoleUser, Disabled: true}
	if err := svc.Store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	few := &store.Client{Name: "phone", OwnerID: u.ID, Email: "few@example.test", Enabled: true, KeepWithoutOwner: true, PublicKey: "few", Addresses: []string{"10.8.0.3/32"}, ExpiresAt: time.Now().Add(24 * time.Hour).Unix()}
	if err := svc.Store.CreateClient(ctx, few); err != nil {
		t.Fatal(err)
	}
	working := svc.Mailer
	svc.Mailer = mail.NewMailer(svc.MailConfig, rec, svc.Log) // sends nothing
	for svc.Mailer.Enqueue(ctx, mail.Message{To: "x@example.test"}) {
	}
	for range unconfirmedClientsPerDay {
		svc.expiryWarnings(ctx)
	}
	warn := func() {
		svc.expiryWarnings(ctx)
		svc.warnUnused(ctx, c, Unused{Noted: 86400, Left: 7})
	}
	warn()
	svc.Mailer = working
	warn()
	warn() // once
	waitMessages(t, rec, 3)
}

// A user can write down one address for many clients, and have them go on
// without the account: the emails about them are as few as to any other address
// that nobody confirmed.
func TestFewEmailsToChosenAddress(t *testing.T) {
	svc, rec := mailService(t)
	ctx := context.Background()
	u := &store.User{Username: "eve", Role: rbac.RoleUser, Email: "eve@example.test", EmailVerified: true}
	if err := svc.Store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	n := 0
	client := func(owner, email string) {
		t.Helper()
		n++
		if err := svc.Store.CreateClient(ctx, &store.Client{Name: "laptop", OwnerID: owner, Email: email, Enabled: true, KeepWithoutOwner: true, PublicKey: fmt.Sprint("k", n),
			Addresses: []string{fmt.Sprintf("10.8.0.%d/32", n+1)}, ExpiresAt: time.Now().Add(24 * time.Hour).Unix()}); err != nil {
			t.Fatal(err)
		}
	}
	for range unconfirmedClientsPerDay + 5 {
		client(u.ID, "stranger@elsewhere.example")
		client("", "devices@example.test") // of an administrator
	}
	client(u.ID, "team@example.test")
	// Another account's clients are not counted with hers.
	mallory := &store.User{Username: "mallory", Role: rbac.RoleUser, Email: "mallory@example.test", EmailVerified: true}
	if err := svc.Store.CreateUser(ctx, mallory); err != nil {
		t.Fatal(err)
	}
	client(mallory.ID, "stranger@elsewhere.example")
	storetest.Exec(t, svc.Store, `UPDATE app_users SET disabled = TRUE`)
	svc.expiryWarnings(ctx)
	svc.expiryWarnings(ctx)
	got := map[string]int{}
	for _, m := range waitMessages(t, rec, 2*unconfirmedClientsPerDay+7) {
		got[m.To]++
	}
	if got["stranger@elsewhere.example"] != unconfirmedClientsPerDay+1 || got["team@example.test"] != 1 {
		t.Error(got)
	}
}

// Nor can one user use up the emails to an address about another's clients, and
// what was not sent is not counted.
func TestFewEmailsPerAccount(t *testing.T) {
	var l noticeLimits
	to := func(account int) recipient {
		return recipient{to: "team@example.test", few: fmt.Sprint(account, " to team@example.test"), shared: true}
	}
	sent := func(account, tries int) (n int) {
		for range tries {
			if _, ok := l.allowClient(to(account)); ok {
				n++
			}
		}
		return n
	}
	for range 100 {
		if giveBack, ok := l.allowClient(to(1)); !ok {
			t.Fatal("what was not sent was counted")
		} else {
			giveBack()
		}
	}
	for account, want := range map[int]int{1: 10, 2: 10} {
		if got := sent(account, 40); got != want {
			t.Errorf("account %d: %d emails, want %d", account, got, want)
		}
	}
	all := 0
	for account := range 10 {
		all += sent(account+3, 40)
	}
	if all != unconfirmedAddressPerDay-20 {
		t.Errorf("%d more emails to one address, want %d", all, unconfirmedAddressPerDay-20)
	}
}

// The email that data is used up is sent later when the queue is full at that
// moment, and only the email: the audit log says it once.
func TestDataWarningSentLater(t *testing.T) {
	ctx := context.Background()
	svc, rec := mailService(t)
	u := &store.User{Username: "eve", Role: rbac.RoleUser, Email: "eve@example.test", EmailVerified: true}
	if err := svc.Store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	c := &store.Client{Name: "laptop", OwnerID: u.ID, Enabled: true, PublicKey: "pk", Addresses: []string{"10.8.0.2/32"}}
	if err := svc.Store.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	limitClient(t, svc, c, dataLimit(1000, store.ActionCut, 0))
	limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(1000, store.ActionCut, 0))
	look := func() {
		t.Helper()
		clients, a, err := svc.clientAssignments(ctx, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.noteBandwidth(ctx, clients, a.access); err != nil {
			t.Fatal(err)
		}
	}
	working := svc.Mailer
	svc.Mailer = mail.NewMailer(svc.MailConfig, rec, svc.Log) // sends nothing
	for svc.Mailer.Enqueue(ctx, mail.Message{To: "x@example.test"}) {
	}
	if err := svc.Store.SaveHistory(ctx, &store.HistoryBatch{Mark: 1, Usage: []store.Usage{
		{ClientID: c.ID, OwnerID: u.ID, LocationID: store.MainLocation, Day: time.Now().Unix() / 86400, RxBytes: 5000}}}); err != nil {
		t.Fatal(err)
	}
	// Not noted as told while it cannot be read whom to tell.
	clients, a, err := svc.clientAssignments(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	storetest.Exec(t, svc.Store, "ALTER TABLE app_users RENAME TO gone")
	err = svc.noteBandwidth(ctx, clients, a.access)
	storetest.Exec(t, svc.Store, "ALTER TABLE gone RENAME TO app_users")
	if err == nil {
		t.Error("the owner was read")
	}
	// Nor when it cannot be read whether there are emails.
	storetest.Exec(t, svc.Store, "ALTER TABLE app_settings RENAME TO gone")
	err = svc.mailBandwidth(ctx, recipient{to: u.Email}, "user", 100, store.BandwidthUse{}, false)
	storetest.Exec(t, svc.Store, "ALTER TABLE gone RENAME TO app_settings")
	if err == nil {
		t.Error("the settings were read")
	}
	look()
	look()
	waitMessages(t, rec, 0)
	svc.Mailer = working
	look()
	look()
	msgs := waitMessages(t, rec, 2)
	if len(svc.untold) != 0 || msgs[0].To != u.Email || msgs[0].Subject == msgs[1].Subject {
		t.Errorf("%v; %q, %q", svc.untold, msgs[0].Subject, msgs[1].Subject)
	}
	for _, action := range []string{"client.data_used", "user.data_used"} {
		if _, n, err := svc.Store.ListAudit(ctx, store.AuditFilter{Query: action}, 10, 0); err != nil || n != 1 {
			t.Errorf("%s: %d entries, %v", action, n, err)
		}
	}
	// A count that begins anew takes back what was not told.
	svc.untold = map[string]int64{store.ClientSubject(c.ID): 100}
	if _, err := svc.Store.ResetBandwidth(ctx, store.ClientSubject(c.ID)); err != nil {
		t.Fatal(err)
	}
	look()
	waitMessages(t, rec, 2)
}

// The saved password is sent to no other server than the one that it was
// entered for, also not by way of none.
func TestSMTPPasswordStaysWithItsServer(t *testing.T) {
	svc := mainService(t)
	const from = "vpn@example.test"
	for _, step := range []struct {
		host, from, password string
		clear                bool
		want                 string // the password then; "-": refused
	}{
		{"localhost", from, "secret", false, "secret"},
		{"127.0.0.1", from, "", false, "-"},
		{"LocalHost", from, "", false, "secret"},
		{"", "", "", false, "secret"},
		{"127.0.0.1", from, "", false, "-"},
		{"127.0.0.1", from, "other", false, "other"},
		{"localhost", from, "", true, ""},
		{"127.0.0.1", from, "", false, ""},
	} {
		_, _, err := svc.UpdateSettings(t.Context(), func(st *Settings) error {
			return svc.SetSMTP(st, SMTPSettings{Host: step.host, From: step.from, Security: mail.SecurityNone}, step.password, step.clear)
		})
		if step.want == "-" {
			if ve := new(ValidationError); !errors.As(err, &ve) || !slices.Equal(ve.Errs, []string{"settings.err_smtp_password_again"}) {
				t.Errorf("%+v: %v", step, err)
			}
			continue
		}
		mc, merr := svc.MailConfig(t.Context())
		if err != nil || merr != nil || mc.Password != step.want || mc.Host != step.host {
			t.Errorf("%+v: %q for %q (%v, %v)", step, mc.Password, mc.Host, err, merr)
		}
	}
	// While the configuration has a password, nothing is asked: the saved one
	// must not come back for another server when that is taken out again.
	save := func(host, password string) {
		t.Helper()
		if _, _, err := svc.UpdateSettings(t.Context(), func(st *Settings) error {
			return svc.SetSMTP(st, SMTPSettings{Host: host, From: from, Security: mail.SecurityNone}, password, false)
		}); err != nil {
			t.Fatal(err)
		}
	}
	save("127.0.0.1", "secret")
	for _, host := range []string{"127.0.0.1", "localhost"} {
		svc.Cfg.SMTP.Password = "configured"
		save(host, "")
		if mc, err := svc.MailConfig(t.Context()); err != nil || mc.Password != "configured" {
			t.Errorf("%s: %q (%v)", host, mc.Password, err)
		}
		svc.Cfg.SMTP.Password = ""
		if mc, err := svc.MailConfig(t.Context()); err != nil || (mc.Password == "secret") != (host == "127.0.0.1") {
			t.Errorf("%s afterwards: %q (%v)", host, mc.Password, err)
		}
	}
}
