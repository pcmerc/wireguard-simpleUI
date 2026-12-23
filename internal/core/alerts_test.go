package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/i18n"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/webhook"
	assets "github.com/pcmerc/wireguard-simpleui/web"
)

// received is a service that gets webhooks.
type received struct {
	*httptest.Server
	mu     sync.Mutex
	status int
	bodies []string
}

func (r *received) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.bodies)
}

func (r *received) answer(status int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status = status
}

// alertService returns a service whose webhooks may go to the receiver.
func alertService(t *testing.T) (*Service, *received, *mail.Recorder) {
	t.Helper()
	svc := mainService(t)
	var err error
	if svc.I18n, err = i18n.Load(assets.FS, "locales"); err != nil {
		t.Fatal(err)
	}
	rec := &mail.Recorder{}
	svc.Mailer = mail.NewMailer(func(context.Context) (mail.Config, error) {
		return mail.Config{Host: "mail.example.com", From: "vpn@example.com"}, nil
	}, rec, nil)
	r := &received{status: http.StatusOK}
	r.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.status == http.StatusOK {
			r.bodies = append(r.bodies, string(b))
		}
		w.WriteHeader(r.status)
	}))
	t.Cleanup(r.Close)
	pool := x509.NewCertPool()
	pool.AddCert(r.Certificate())
	svc.webhookSender = webhook.NewTestSender(&tls.Config{RootCAs: pool, ServerName: "example.com"})
	return svc, r, rec
}

func (r *received) address() string {
	return strings.Replace(r.URL, "127.0.0.1", "localhost", 1) + "/hook/s3cret-token"
}

func mkChannel(t *testing.T, svc *Service, in ChannelInput) *store.AlertChannel {
	t.Helper()
	in.Enabled, in.Language = true, "en"
	if in.Name == "" {
		in.Name = in.Format
	}
	if in.Kinds == nil {
		in.Kinds = svc.AlertKinds()
	}
	c, _, err := svc.SaveAlertChannel(context.Background(), nil, in)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func openKinds(t *testing.T, svc *Service) []string {
	t.Helper()
	all, err := svc.Store.OpenAlerts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range all {
		out = append(out, a.Kind+" "+a.Name)
	}
	slices.Sort(out)
	return out
}

// An alert is raised once a problem lasts, told once, also over a restart,
// and resolved once the problem has been gone for a while.
func TestAlerts(t *testing.T) {
	ctx := context.Background()
	svc, hook, _ := alertService(t)
	all := mkChannel(t, svc, ChannelInput{Format: webhook.FormatSlack, Target: hook.address()})
	mkChannel(t, svc, ChannelInput{Name: "other", Format: webhook.FormatJSON, Target: hook.address(), Kinds: []string{AlertBackup}})
	loc := join(t, svc, mkLocation(t, svc, "fra"), pinOf("ab"))
	mkLocation(t, svc, "unjoined")
	start := time.Now()
	at := func(d time.Duration, want ...string) {
		t.Helper()
		if err := svc.checkAlerts(ctx, start.Add(d)); err != nil {
			t.Fatal(err)
		}
		if got := openKinds(t, svc); !slices.Equal(got, want) {
			t.Fatalf("after %s: %v, want %v", d, got, want)
		}
		if err := svc.deliverAlerts(ctx); err != nil {
			t.Fatal(err)
		}
	}
	contact := func(d time.Duration, e string) {
		t.Helper()
		if err := svc.LocationReport(ctx, loc, Report{Version: "1.0.0", Implementation: "wireguard", Error: e}); err != nil {
			t.Fatal(err)
		}
		svc.statsMu.Lock()
		svc.locStatus[loc.ID].LastSeen = start.Add(d)
		svc.statsMu.Unlock()
	}
	at(0)
	at(4 * time.Minute)
	at(5*time.Minute, "worker_offline fra")
	svc.alerts = alertState{} // a restart
	at(6*time.Minute, "worker_offline fra")
	if got := hook.got(); len(got) != 1 || !strings.Contains(got[0], "fra") || !strings.Contains(got[0], start.UTC().Format("2006-01-02 15:04")) {
		t.Fatal(got)
	}

	// It is back, but cannot apply its rules. The reason is not sent.
	contact(7*time.Minute, "iptables: secret detail")
	at(7*time.Minute, "worker_offline fra")
	contact(8*time.Minute, "iptables: secret detail")
	at(8*time.Minute, "not_applied fra", "worker_offline fra")
	// Gone again within the time: it was never over, and what cannot be
	// known stays as it was.
	at(11*time.Minute, "not_applied fra", "worker_offline fra")
	contact(12*time.Minute, "")
	at(12*time.Minute, "not_applied fra", "worker_offline fra")
	contact(17*time.Minute, "")
	at(17 * time.Minute)
	got := hook.got()
	if len(got) != 4 {
		t.Fatal(got)
	}
	for i, want := range []string{"Problem", "Problem", "Solved", "Solved"} {
		if !strings.Contains(got[i], want) || strings.Contains(got[i], "secret detail") {
			t.Errorf("message %d: %s", i, got[i])
		}
	}

	svc.backups.err = errors.New("disk full")
	at(18*time.Minute, "backup_failed ")
	svc.backups.err = nil
	at(19*time.Minute, "backup_failed ")
	contact(24*time.Minute, "")
	at(24 * time.Minute)
	if got := hook.got()[4:]; len(got) != 4 { // two channels
		t.Error(got)
	}
	past, err := svc.Store.PastAlerts(ctx, 10)
	if err != nil || len(past) != 3 || past[0].Detail != "disk full" || past[0].ResolvedAt != start.Add(19*time.Minute).Unix() {
		t.Error(past, err)
	}
	if err := svc.Store.PurgeAlerts(ctx, start.Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if past, err = svc.Store.PastAlerts(ctx, 10); err != nil || len(past) != 0 {
		t.Error(past, err)
	}
	if c, err := svc.Store.GetAlertChannel(ctx, all.ID); err != nil || c.SentAt == 0 || c.FailedAt != 0 {
		t.Error(c, err)
	}
}

// Whoever locks accounts cannot cause a message for each.
func TestAlertLockedAccounts(t *testing.T) {
	ctx := context.Background()
	svc, _, rec := alertService(t)
	mkChannel(t, svc, ChannelInput{Format: store.AlertEmail, Target: "Admin@Example.com"})
	now := time.Now()
	for i := range 40 {
		at := now.Add(time.Duration(i) * 10 * time.Minute)
		if i < 7 {
			u := &store.User{Username: "user" + string(rune('a'+i)), Role: "user", PasswordHash: "x"}
			if err := svc.Store.CreateUser(ctx, u); err != nil {
				t.Fatal(err)
			}
			if err := svc.Store.RecordLoginFailure(ctx, u.ID, at.Add(time.Minute).Unix()); err != nil {
				t.Fatal(err)
			}
		}
		if err := svc.checkAlerts(ctx, at); err != nil {
			t.Fatal(err)
		}
		if err := svc.deliverAlerts(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if m := rec.Messages(); len(m) != 1 || m[0].To != "admin@example.com" || !strings.Contains(m[0].Body, "usera") {
		t.Fatal(m)
	}
	if got := openKinds(t, svc); len(got) != 0 {
		t.Error("still open:", got)
	}
}

// Messages wait for a service that does not answer, in their order, hold up
// no other channel, and are given up after a day.
func TestAlertRetries(t *testing.T) {
	ctx := context.Background()
	svc, hook, rec := alertService(t)
	c := mkChannel(t, svc, ChannelInput{Format: webhook.FormatJSON, Target: hook.address()})
	mkChannel(t, svc, ChannelInput{Format: store.AlertEmail, Target: "admin@example.com"})
	hook.answer(http.StatusInternalServerError)
	at := time.Now().Unix()
	raise := func(name string) *store.Alert {
		t.Helper()
		at++ // the order of problems of the same second does not matter
		a := &store.Alert{Kind: AlertNotApplied, Subject: name, Name: name, RaisedAt: at}
		if err := svc.Store.RaiseAlert(ctx, a); err != nil {
			t.Fatal(err)
		}
		if err := svc.deliverAlerts(ctx); err != nil {
			t.Fatal(err)
		}
		return a
	}
	channel := func() *store.AlertChannel {
		t.Helper()
		c, err := svc.Store.GetAlertChannel(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a := raise("one")
	raise("two")
	if len(rec.Messages()) != 2 {
		t.Error("the other channel waits")
	}
	if c := channel(); c.FailedAt == 0 || !strings.Contains(c.Error, "500") || strings.Contains(c.Error, "s3cret") {
		t.Errorf("%+v", c)
	}
	if _, err := svc.Store.NextAlertMessage(ctx, c.ID, time.Now().Unix()); !errors.Is(err, store.ErrNotFound) {
		t.Error("tried again at once:", err)
	}
	m, err := svc.Store.NextAlertMessage(ctx, c.ID, time.Now().Add(time.Hour).Unix())
	if err != nil || m.Alert.Name != "one" || m.Attempts != 1 {
		t.Fatal(m, err)
	}

	// Saved again, the channel is tried at once.
	hook.answer(http.StatusOK)
	a.ResolvedAt = time.Now().Unix()
	if err := svc.Store.ResolveAlert(ctx, a, true); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.UpdateAlertChannel(ctx, channel()); err != nil {
		t.Fatal(err)
	}
	if err := svc.deliverAlerts(ctx); err != nil {
		t.Fatal(err)
	}
	got := hook.got()
	if len(got) != 3 {
		t.Fatal(got)
	}
	var types []string
	for _, b := range got {
		var w struct {
			Type string
			Data struct{ Location string }
		}
		if err := json.Unmarshal([]byte(b), &w); err != nil {
			t.Fatal(err)
		}
		types = append(types, w.Type+" "+w.Data.Location)
	}
	if types[0] != "alert.raised one" && types[1] != "alert.raised one" || slices.Index(types, "alert.raised one") > slices.Index(types, "alert.resolved one") {
		t.Error(types)
	}
	if c := channel(); c.FailedAt != 0 || c.Error != "" || c.SentAt == 0 {
		t.Errorf("%+v", c)
	}

	// Given up.
	hook.answer(http.StatusNotFound)
	raise("three")
	if m, err = svc.Store.NextAlertMessage(ctx, c.ID, 1<<40); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.AlertMessageFailed(ctx, m, time.Now().Unix(), 0, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Store.NextAlertMessage(ctx, c.ID, 1<<40); !errors.Is(err, store.ErrNotFound) {
		t.Error("not given up:", err)
	}
	// Nothing waits for a channel that is off.
	raise("four")
	off := channel()
	off.Enabled = false
	if err := svc.Store.UpdateAlertChannel(ctx, off); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Store.NextAlertMessage(ctx, c.ID, 1<<40); !errors.Is(err, store.ErrNotFound) {
		t.Error("waits for a channel that is off:", err)
	}
}

// What is stored of a webhook does not say where it goes, and a channel can
// be changed without saying it again.
func TestSaveAlertChannel(t *testing.T) {
	ctx := context.Background()
	svc, hook, _ := alertService(t)
	in := ChannelInput{Name: "ops", Format: webhook.FormatJSON, Target: hook.address(), Language: "de", Kinds: []string{AlertBackup, "nonsense"}, Enabled: true}
	c, secret, err := svc.SaveAlertChannel(ctx, nil, in)
	if err != nil || !strings.HasPrefix(secret, "whsec_") {
		t.Fatal(secret, err)
	}
	if strings.Contains(c.Target, "s3cret") || strings.Contains(c.Secret, "whsec") || !strings.HasPrefix(c.Host, "localhost:") || !slices.Equal(c.Kinds, []string{AlertBackup}) {
		t.Errorf("%+v", c)
	}
	in.Target, in.Name, in.Format = "", "renamed", webhook.FormatSlack
	c2, again, err := svc.SaveAlertChannel(ctx, c, in)
	if err != nil || again != "" || c2.Target != c.Target || c2.Secret != c.Secret || c2.Format != webhook.FormatJSON || c2.Name != "renamed" {
		t.Errorf("%+v %q %v", c2, again, err)
	}
	in.NewSecret = true
	if _, again, err = svc.SaveAlertChannel(ctx, c2, in); err != nil || again == "" || again == secret {
		t.Error(again, err)
	}
	if err := svc.TestAlertChannel(ctx, c); err != nil || len(hook.got()) != 1 || !strings.Contains(hook.got()[0], "alert.test") {
		t.Error(hook.got(), err)
	}
	// The stored values belong to their channel.
	other := *c
	other.ID = "other"
	if err := svc.TestAlertChannel(ctx, &other); err == nil {
		t.Error("sent with the address of another channel")
	}
	for _, bad := range []ChannelInput{
		{Name: "x", Format: "xml", Target: "https://example.com/", Language: "en", Kinds: []string{AlertBackup}},
		{Name: "x", Format: "json", Target: "", Language: "en", Kinds: []string{AlertBackup}},
		{Name: "x", Format: "json", Target: "http://example.com/", Language: "en", Kinds: []string{AlertBackup}},
		{Name: "x", Format: "json", Target: "https://10.0.0.1/", Language: "en", Kinds: []string{AlertBackup}},
		{Name: "x", Format: "email", Target: "nobody", Language: "en", Kinds: []string{AlertBackup}},
		{Name: "x", Format: "email", Target: "a@example.com\r\nBcc: b@example.com", Language: "en", Kinds: []string{AlertBackup}},
		{Name: "", Format: "email", Target: "a@example.com", Language: "en", Kinds: []string{AlertBackup}},
		{Name: "x", Format: "email", Target: "a@example.com", Language: "xx", Kinds: []string{AlertBackup}},
		{Name: "x", Format: "email", Target: "a@example.com", Language: "en", Kinds: []string{"nonsense"}},
	} {
		var ve *ValidationError
		if _, _, err := svc.SaveAlertChannel(ctx, nil, bad); !errors.As(err, &ve) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	for range store.MaxAlertChannels - 1 {
		mkChannel(t, svc, ChannelInput{Format: "email", Target: "a@example.com"})
	}
	var ve *ValidationError
	in.Target, in.Format = "a@example.com", "email"
	if _, _, err := svc.SaveAlertChannel(ctx, nil, in); !errors.As(err, &ve) {
		t.Error("too many:", err)
	}
	if err := svc.Store.DeleteAlertChannel(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Store.GetAlertChannel(ctx, c.ID); !errors.Is(err, store.ErrNotFound) {
		t.Error(err)
	}
}
