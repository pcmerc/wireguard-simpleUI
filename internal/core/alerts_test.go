package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/pcmerc/wireguard-simpleui/internal/auditfwd"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/i18n"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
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
	svc.Cfg.Backup.Passphrase = "a passphrase for backups"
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

// deliverAlerts sends what waits, and returns an error of the database.
func (svc *Service) deliverAlerts(ctx context.Context) error {
	if err := svc.startSending(ctx); err != nil {
		return err
	}
	svc.sending.wg.Wait()
	svc.sending.mu.Lock()
	defer svc.sending.mu.Unlock()
	var errs []error
	for _, err := range svc.sending.failing {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func noWait(int64) int64 { return 0 }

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
		// The page names those that are locked now.
		if got := openKinds(t, svc); i < 7 && !slices.Equal(got, []string{"accounts_locked user" + string(rune('a'+i))}) {
			t.Fatalf("round %d: %v", i, got)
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
		if _, err := svc.Store.RaiseAlert(ctx, a); err != nil {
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
	if _, _, err := svc.Store.TakeAlertMessage(ctx, c.ID, time.Now().Unix(), noWait); !errors.Is(err, store.ErrNotFound) {
		t.Error("tried again at once:", err)
	}
	_, m, err := svc.Store.TakeAlertMessage(ctx, c.ID, time.Now().Add(time.Hour).Unix(), noWait)
	if err != nil || m.Alert.Name != "one" || m.Attempts != 2 {
		t.Fatal(m, err)
	}

	// Saved again, the channel is tried at once.
	hook.answer(http.StatusOK)
	a.ResolvedAt = time.Now().Unix()
	if err := svc.Store.ResolveAlert(ctx, a, true); err != nil {
		t.Fatal(err)
	}
	same := channel()
	if err := svc.Store.UpdateAlertChannel(ctx, same, store.ChannelVersion(same)); err != nil {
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
	cur, m, err := svc.Store.TakeAlertMessage(ctx, c.ID, 1<<40, noWait)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.AlertMessageFailed(ctx, cur, m, time.Now().Unix(), 0, "x"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Store.TakeAlertMessage(ctx, c.ID, 1<<40, noWait); !errors.Is(err, store.ErrNotFound) {
		t.Error("not given up:", err)
	}
	// Nothing waits for a channel that is off.
	raise("four")
	off := channel()
	version := store.ChannelVersion(off)
	off.Enabled = false
	if err := svc.Store.UpdateAlertChannel(ctx, off, version); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.UpdateAlertChannel(ctx, off, version); !errors.Is(err, store.ErrChanged) {
		t.Error("an old version saved:", err)
	}
	if _, _, err := svc.Store.TakeAlertMessage(ctx, c.ID, 1<<40, noWait); !errors.Is(err, store.ErrNotFound) {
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
	in.Target, in.Name, in.Format, in.Version = "", "renamed", webhook.FormatSlack, store.ChannelVersion(c)
	c2, again, err := svc.SaveAlertChannel(ctx, c, in)
	if err != nil || again != "" || c2.Target != c.Target || c2.Secret != c.Secret || c2.Format != webhook.FormatJSON || c2.Name != "renamed" {
		t.Errorf("%+v %q %v", c2, again, err)
	}
	var stale *ValidationError
	if _, _, err := svc.SaveAlertChannel(ctx, c, in); !errors.As(err, &stale) {
		t.Error("a form opened before the last change was saved:", err)
	}
	in.NewSecret, in.Version = true, store.ChannelVersion(c2)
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

// While nothing can be written, nothing is sent: it would be sent again and
// again.
func TestAlertsUnrecorded(t *testing.T) {
	if d := os.Getenv("WGSUI_TEST_DB_DRIVER"); d != "" && d != "sqlite" {
		t.Skip("uses a trigger of SQLite")
	}
	ctx := context.Background()
	svc, hook, _ := alertService(t)
	mkChannel(t, svc, ChannelInput{Format: webhook.FormatSlack, Target: hook.address()})
	if _, err := svc.Store.RaiseAlert(ctx, &store.Alert{Kind: AlertBackup, RaisedAt: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	storetest.Exec(t, svc.Store, `CREATE TRIGGER full BEFORE UPDATE ON alert_messages BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END`)
	for range 5 {
		if err := svc.deliverAlerts(ctx); err == nil {
			t.Fatal("no error")
		}
	}
	if got := hook.got(); len(got) != 0 {
		t.Errorf("sent %d times", len(got))
	}
	// Only the outcome cannot be written: sent once, and later again.
	storetest.Exec(t, svc.Store, `DROP TRIGGER full`)
	storetest.Exec(t, svc.Store, `CREATE TRIGGER full BEFORE UPDATE ON alert_messages WHEN NEW.done_at > 0 BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END`)
	for range 5 {
		_ = svc.deliverAlerts(ctx)
	}
	if got := hook.got(); len(got) != 1 {
		t.Errorf("sent %d times", len(got))
	}
	storetest.Exec(t, svc.Store, `DROP TRIGGER full`)
	if err := svc.deliverAlerts(ctx); err != nil {
		t.Error(err)
	}
}

// What waits goes to the address that the channel has when it is sent, and
// a failure at the old one says nothing about the new one.
func TestAlertChannelChangedMeanwhile(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := alertService(t)
	var (
		mu    sync.Mutex
		paths []string
		c     *store.AlertChannel
		base  string
	)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/old" {
			if _, _, err := svc.SaveAlertChannel(ctx, c, ChannelInput{Name: "x", Target: base + "/new", Language: "en", Kinds: svc.AlertKinds(), Enabled: true, Version: store.ChannelVersion(c)}); err != nil {
				t.Error(err)
			}
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer ts.Close()
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	svc.webhookSender = webhook.NewTestSender(&tls.Config{RootCAs: pool, ServerName: "example.com"})
	base = strings.Replace(ts.URL, "127.0.0.1", "localhost", 1)
	c = mkChannel(t, svc, ChannelInput{Format: webhook.FormatSlack, Target: base + "/old"})
	for i := range 3 {
		if _, err := svc.Store.RaiseAlert(ctx, &store.Alert{Kind: AlertOffline, Subject: strconv.Itoa(i), RaisedAt: time.Now().Unix() + int64(i)}); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := svc.deliverAlerts(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(paths, []string{"/old", "/new", "/new", "/new"}) {
		t.Error(paths)
	}
	if c, err := svc.Store.GetAlertChannel(ctx, c.ID); err != nil || c.FailedAt != 0 || c.Error != "" || c.SentAt == 0 {
		t.Errorf("%+v %v", c, err)
	}
}

// A channel that hangs does not hold up the others.
func TestAlertChannelHangs(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	svc, hook, _ := alertService(t)
	begun := make(chan struct{}, 1)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		begun <- struct{}{}
		<-r.Context().Done()
	}))
	defer ts.Close()
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	pool.AddCert(hook.Certificate())
	svc.webhookSender = webhook.NewTestSender(&tls.Config{RootCAs: pool, ServerName: "example.com"})
	mkChannel(t, svc, ChannelInput{Name: "dead", Format: webhook.FormatSlack, Target: strings.Replace(ts.URL, "127.0.0.1", "localhost", 1)})
	mkChannel(t, svc, ChannelInput{Name: "live", Format: webhook.FormatSlack, Target: hook.address()})
	for i := range 3 {
		if _, err := svc.Store.RaiseAlert(ctx, &store.Alert{Kind: AlertOffline, Subject: strconv.Itoa(i), RaisedAt: time.Now().Unix()}); err != nil {
			t.Fatal(err)
		}
		for n := 0; len(hook.got()) <= i; n++ {
			if n > 200 {
				t.Fatal("the live channel waits for the dead one")
			}
			if err := svc.startSending(ctx); err != nil {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	<-begun
	stop()
	svc.sending.wg.Wait()
	if len(begun) != 0 {
		t.Error("sent to the dead channel again while it hangs")
	}
}

// An alert about what is not watched any more is closed without telling
// that it works again.
func TestAlertUnwatched(t *testing.T) {
	ctx := context.Background()
	svc, hook, _ := alertService(t)
	mkChannel(t, svc, ChannelInput{Format: webhook.FormatSlack, Target: hook.address()})
	loc := join(t, svc, mkLocation(t, svc, "fra"), pinOf("ab"))
	off := join(t, svc, mkLocation(t, svc, "ams"), pinOf("cd"))
	start := time.Now()
	step := func(d time.Duration, want ...string) {
		t.Helper()
		if err := svc.checkAlerts(ctx, start.Add(d)); err != nil {
			t.Fatal(err)
		}
		if err := svc.deliverAlerts(ctx); err != nil {
			t.Fatal(err)
		}
		if got := openKinds(t, svc); !slices.Equal(got, want) {
			t.Fatalf("after %s: %v, want %v", d, got, want)
		}
	}
	step(0)
	step(5*time.Minute, "worker_offline ams", "worker_offline fra")
	if err := svc.Store.DeleteLocation(ctx, loc.ID); err != nil {
		t.Fatal(err)
	}
	storetest.Exec(t, svc.Store, `UPDATE locations SET enabled = FALSE WHERE id = '`+off.ID+`'`)
	step(6 * time.Minute)
	if got := hook.got(); len(got) != 2 || strings.Contains(strings.Join(got, ""), "Solved") {
		t.Error(got)
	}
}

// After a restart it is not known whether the audit log can be forwarded
// until there is something to forward.
func TestAlertForwardRestart(t *testing.T) {
	ctx := context.Background()
	svc, hook, _ := alertService(t)
	mkChannel(t, svc, ChannelInput{Format: webhook.FormatSlack, Target: hook.address()})
	target, err := config.ParseAuditTarget("tcp://127.0.0.1:1") // nothing listens
	if err != nil {
		t.Fatal(err)
	}
	begin := func() {
		if svc.Forward, err = auditfwd.New(target, "", slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
	}
	end := func() {
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		svc.Forward.Close(cctx)
	}
	begin()
	svc.Audit(ctx, nil, "", "x.y", "t", "d")
	for i := 0; i < 250 && svc.Forward.Status().Err == ""; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	start := time.Now()
	for _, d := range []time.Duration{0, 5 * time.Minute, 6 * time.Minute, 12 * time.Minute, 30 * time.Minute} {
		if d == 6*time.Minute {
			end()
			begin()
			svc.alerts = alertState{}
		}
		if err := svc.checkAlerts(ctx, start.Add(d)); err != nil {
			t.Fatal(err)
		}
		if got := openKinds(t, svc); d > 0 && !slices.Equal(got, []string{"audit_forward_failed "}) {
			t.Fatalf("after %s: %v", d, got)
		}
	}
	end()
}

// Whoever wants every message also gets those that there can be only once
// the server has other locations.
func TestAlertKindsBeforeLocations(t *testing.T) {
	ctx := context.Background()
	svc, hook, _ := alertService(t)
	mode := svc.Cfg.Cluster.Mode
	svc.Cfg.Cluster.Mode = ""
	all := mkChannel(t, svc, ChannelInput{Format: webhook.FormatSlack, Target: hook.address()})
	some := mkChannel(t, svc, ChannelInput{Name: "some", Format: webhook.FormatSlack, Target: hook.address(), Kinds: []string{AlertBackup}})
	if !slices.Contains(all.Kinds, AlertOffline) || slices.Contains(some.Kinds, AlertOffline) {
		t.Error(all.Kinds, some.Kinds)
	}
	// Editing it in standalone mode, where the form does not show it, keeps it.
	c, _, err := svc.SaveAlertChannel(ctx, all, ChannelInput{Name: "x", Language: "en", Kinds: []string{AlertBackup}, Enabled: true, Version: store.ChannelVersion(all)})
	if err != nil || !slices.Equal(c.Kinds, []string{AlertBackup, AlertOffline}) {
		t.Error(c, err)
	}
	svc.Cfg.Cluster.Mode = mode
}

// twoServers returns a function that lets the given of two servers, a and b
// on the hosts "a" and "b", check for problems d after the start. b's clock is
// ahead by skew.
func twoServers(t *testing.T, skew time.Duration) (a, b *Service, hook *received, at func(d time.Duration, running ...*Service) []string) {
	t.Helper()
	ctx := context.Background()
	a, hook, _ = alertService(t)
	a.Cfg.Cluster.Mode = ""
	mkChannel(t, a, ChannelInput{Format: webhook.FormatSlack, Target: hook.address()})
	b = &Service{Cfg: a.Cfg, Store: a.Store, Box: a.Box, Device: a.Device, Collector: a.Collector, Firewall: a.Firewall, Log: a.Log,
		Mailer: a.Mailer, I18n: a.I18n, webhookSender: a.webhookSender}
	start := time.Now()
	return a, b, hook, func(d time.Duration, running ...*Service) []string {
		t.Helper()
		clock := func(svc *Service) (string, time.Time) {
			if svc == a {
				return "a", start.Add(d)
			}
			return "b", start.Add(d + skew)
		}
		for _, svc := range running {
			host, now := clock(svc)
			if svc.running.id == "" {
				svc.running.id = secure.RandomID()
			}
			if err := svc.Store.MarkRunning(ctx, &store.Instance{ID: svc.running.id, Host: host, At: now.Unix()}); err != nil {
				t.Fatal(err)
			}
		}
		for _, svc := range running {
			if _, now := clock(svc); svc.checkAlerts(ctx, now) != nil {
				t.Fatal("check failed")
			}
		}
		open, err := a.Store.OpenAlerts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var details []string
		for _, al := range open {
			details = append(details, al.Detail)
		}
		slices.Sort(details)
		return details
	}
}

// minutes calls at every 30 seconds between two times, and fails when want
// is not open.
func minutes(t *testing.T, at func(time.Duration, ...*Service) []string, from, to int, want []string, running ...*Service) {
	t.Helper()
	for d := time.Duration(from) * time.Minute; d < time.Duration(to)*time.Minute; d += 30 * time.Second {
		if got := at(d, running...); !slices.Equal(got, want) {
			t.Fatalf("after %s: %q, want %q", d, got, want)
		}
	}
}

// Of two servers with one database, each tells of its own problems, and only
// it knows when they are over, whatever the clock of the other one says.
func TestAlertsOfTwoServers(t *testing.T) {
	for _, skew := range []time.Duration{0, 10 * time.Minute, -10 * time.Minute} {
		a, b, hook, at := twoServers(t, skew)
		a.backups.err = errors.New("disk full")
		minutes(t, at, 0, 30, []string{"a: disk full"}, a, b)
		b.backups.err = errors.New("no such folder")
		minutes(t, at, 30, 60, []string{"a: disk full", "b: no such folder"}, a, b)
		a.backups.err = nil
		minutes(t, at, 60, 65, []string{"a: disk full", "b: no such folder"}, a, b)
		at(65*time.Minute, a, b)
		minutes(t, at, 66, 90, []string{"b: no such folder"}, a, b)
		if err := a.deliverAlerts(context.Background()); err != nil || len(hook.got()) != 3 {
			t.Errorf("clocks %s apart: messages %v (%v)", skew, hook.got(), err)
		}
	}
}

// Of several main servers, a worker reports to one: the others do not take it
// for lost, unless it is.
func TestAlertsOfWorkerElsewhere(t *testing.T) {
	ctx := t.Context()
	a, b, hook, at := twoServers(t, 0)
	a.Cfg.Cluster.Mode = "main"
	l := join(t, a, mkLocation(t, a, "Berlin"), strings.Repeat("a", 64))
	start := time.Now()
	a.locStatus = map[string]*LocationStatus{}
	at2 := func(contact bool) func(time.Duration, ...*Service) []string {
		return func(d time.Duration, running ...*Service) []string {
			if now := start.Add(d); contact {
				a.locStatus[l.ID] = &LocationStatus{LastSeen: now, Complete: true}
				if err := a.Store.TouchLocation(ctx, l.ID, l.TLSPin, now.Unix(), "wireguard", "0.14.6"); err != nil {
					t.Fatal(err)
				}
			}
			return at(d, running...)
		}
	}
	minutes(t, at2(true), 0, 30, nil, a, b)
	minutes(t, at2(false), 30, 36, nil, a, b)
	minutes(t, at2(false), 38, 60, []string{""}, a, b)
	minutes(t, at2(true), 60, 65, []string{""}, a, b)
	at2(true)(65*time.Minute, a, b)
	minutes(t, at2(true), 66, 70, nil, a, b)
	if err := a.deliverAlerts(ctx); err != nil || len(hook.got()) != 2 {
		t.Errorf("messages %v (%v)", hook.got(), err)
	}
	// The server that it reports to is gone, and it with it.
	minutes(t, at2(false), 70, 76, nil, b)
	minutes(t, at2(false), 79, 90, []string{""}, b)
}

// A worker that could not apply its settings and then reports to another
// server tells that one whether it works. And the message about one that is
// lost with its server names its last contact with any.
func TestAlertsOfWorkerThatMoves(t *testing.T) {
	a, b, hook, at := twoServers(t, 0)
	a.Cfg.Cluster.Mode, b.Cfg.Cluster.Mode = "main", "main"
	l := join(t, a, mkLocation(t, a, "Berlin"), strings.Repeat("a", 64))
	start := time.Now()
	a.locStatus, b.locStatus = map[string]*LocationStatus{}, map[string]*LocationStatus{}
	to := func(svc *Service, wrong string) func(time.Duration, ...*Service) []string {
		return func(d time.Duration, running ...*Service) []string {
			now := start.Add(d)
			svc.locStatus[l.ID] = &LocationStatus{LastSeen: now, Complete: true, Error: wrong}
			if err := svc.Store.TouchLocation(t.Context(), l.ID, l.TLSPin, now.Unix(), "wireguard", "0.14.6"); err != nil {
				t.Fatal(err)
			}
			return at(d, running...)
		}
	}
	told := func(want int) {
		t.Helper()
		if err := a.deliverAlerts(t.Context()); err != nil || len(hook.got()) != want {
			t.Errorf("%d messages, want %d: %v (%v)", len(hook.got()), want, hook.got(), err)
		}
	}
	to(b, "")(0, a, b)
	to(a, "tc: not found")(time.Minute, a, b)
	minutes(t, to(a, "tc: not found"), 3, 30, []string{"a: tc: not found"}, a, b)
	told(1)
	to(b, "")(30*time.Minute, a, b)
	minutes(t, to(b, ""), 36, 60, nil, a, b)
	told(2)
	to(b, "nft: failed")(60*time.Minute, a, b)
	minutes(t, to(b, "nft: failed"), 62, 70, []string{"b: nft: failed"}, a, b)
	told(3)
	to(a, "")(70*time.Minute, a, b)
	minutes(t, to(a, ""), 76, 300, nil, a, b)
	told(4)
	at(310*time.Minute, b) // the other one too is gone
	at(316*time.Minute, b)
	open, err := b.Store.OpenAlerts(t.Context())
	if err != nil || len(open) != 1 || open[0].Kind != AlertOffline {
		t.Fatal(open, err)
	}
	if since := time.Unix(open[0].RaisedAt, 0).Sub(start); since < 299*time.Minute || since > 300*time.Minute {
		t.Errorf("without contact since %v", since)
	}
}

// Clients that expired, or were not used, are named in the service's log and
// disconnected as soon as they are disabled.
func TestDisabledClientsLogged(t *testing.T) {
	ctx := t.Context()
	svc := mainService(t)
	var log bytes.Buffer
	svc.Log = slog.New(slog.NewTextHandler(&log, nil))
	late, idle := mkClient(t, svc, "late", ""), mkClient(t, svc, "idle", "")
	mkClient(t, svc, "kept", "")
	peers := func(want int) {
		t.Helper()
		if ps, err := svc.applier.Device.Peers(ctx); err != nil || len(ps) != want {
			t.Errorf("%d connected, not %d (%v)", len(ps), want, err)
		}
	}
	if err := svc.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	peers(3)
	storetest.Exec(t, svc.Store, "UPDATE clients SET expires_at = 1000 WHERE id = '"+late.ID+"'")
	svc.expire(ctx)
	peers(2)
	tr := newTracker(t, svc)
	tr.restart(true)
	unusedAfter(t, svc, 30, 7)
	if _, _, err := svc.UpdateSettings(ctx, func(s *Settings) error { s.UnusedFrom = 0; return nil }); err != nil {
		t.Fatal(err)
	}
	age(t, svc, tr.now, 100)
	storetest.Exec(t, svc.Store, "UPDATE clients SET idle_noted = "+strconv.FormatInt(tr.now.Unix()-20*86400, 10)+", keep_unused = (name = 'kept')")
	watch(t, svc, store.MainLocation, tr.now, 50)
	svc.disableUnused(ctx, tr.now)
	peers(1)
	for c, action := range map[*store.Client]string{late: "client.expired", idle: "client.unused"} {
		if want := "msg=audit actor=system action=" + action + " target=" + c.Name + " "; strings.Count(log.String(), want) != 1 {
			t.Errorf("%q is not there once:\n%s", want, log.String())
		}
	}
}

// What could be disabled of the clients that expired is in the audit log, and
// applied, also when the database failed for another one.
func TestExpireWhatCan(t *testing.T) {
	if d := os.Getenv("WGSUI_TEST_DB_DRIVER"); d != "" && d != "sqlite" {
		t.Skip("uses a trigger of SQLite")
	}
	svc := mainService(t)
	for _, name := range []string{"one", "held", "two"} {
		c := mkClient(t, svc, name, "")
		storetest.Exec(t, svc.Store, "UPDATE clients SET expires_at = 1000 WHERE id = '"+c.ID+"'")
	}
	storetest.Exec(t, svc.Store, "CREATE TRIGGER held BEFORE UPDATE ON clients WHEN NEW.name = 'held' BEGIN SELECT RAISE(ABORT, 'held'); END")
	svc.expire(t.Context())
	log, _, err := svc.Store.ListAudit(t.Context(), store.AuditFilter{Query: "client.expired"}, 10, 0)
	if err != nil || len(log) != 2 {
		t.Errorf("%d in the audit log (%v)", len(log), err)
	}
}

// A contact that was recorded while the clock was ahead is put right with the
// next: other servers go by it.
func TestContactRecordedAhead(t *testing.T) {
	ctx := t.Context()
	svc := mainService(t)
	l := join(t, svc, mkLocation(t, svc, "Berlin"), strings.Repeat("a", 64))
	now := time.Now().Unix()
	report := func() {
		t.Helper()
		if err := svc.LocationReport(ctx, l, Report{Version: "1.0.0", Implementation: "wireguard"}); err != nil {
			t.Fatal(err)
		}
	}
	report()
	if err := svc.Store.TouchLocation(ctx, l.ID, l.TLSPin, now+7200, "wireguard", "1.0.0"); err != nil {
		t.Fatal(err)
	}
	report()
	if l, err := svc.Store.GetLocation(ctx, l.ID); err != nil || l.LastSeen > now+60 {
		t.Errorf("last contact %d s ahead (%v)", l.LastSeen-now, err)
	}
}

// The problem of a server that stops goes on with the one that is started
// in its place. Another one does not say that it is solved.
func TestAlertsOfStoppedServer(t *testing.T) {
	ctx := context.Background()
	restart := func(svc *Service) {
		svc.markStopped(ctx)
		svc.running, svc.alerts = runningState{}, alertState{}
	}
	t.Run("restarted", func(t *testing.T) {
		a, b, hook, at := twoServers(t, 0)
		a.backups.err = errors.New("disk full")
		minutes(t, at, 0, 10, []string{"a: disk full"}, a, b)
		restart(a)
		minutes(t, at, 10, 40, []string{"a: disk full"}, a, b)
		restart(a)
		a.backups.err = nil
		minutes(t, at, 40, 45, []string{"a: disk full"}, a, b)
		at(45*time.Minute, a, b)
		minutes(t, at, 46, 50, nil, a, b)
		if err := a.deliverAlerts(ctx); err != nil || len(hook.got()) != 2 {
			t.Errorf("messages %v (%v)", hook.got(), err)
		}
	})
	t.Run("gone", func(t *testing.T) {
		a, b, hook, at := twoServers(t, 0)
		c := &Service{Cfg: b.Cfg, Store: b.Store, Box: b.Box, Device: b.Device, Collector: b.Collector, Firewall: b.Firewall, Log: b.Log,
			Mailer: b.Mailer, I18n: b.I18n, webhookSender: b.webhookSender} // on the host of b
		a.backups.err = errors.New("disk full")
		minutes(t, at, 0, 10, []string{"a: disk full"}, a, b, c)
		minutes(t, at, 10, 17, []string{"a: disk full"}, b, c) // 3 minutes until it counts as stopped, and 5
		at(18*time.Minute, b, c)
		minutes(t, at, 19, 30, nil, b, c)
		if err := a.deliverAlerts(ctx); err != nil || len(hook.got()) != 1 {
			t.Errorf("messages %v (%v)", hook.got(), err)
		}
	})
	t.Run("the other one has it too", func(t *testing.T) {
		a, b, hook, at := twoServers(t, 0)
		a.backups.err = errors.New("disk full")
		minutes(t, at, 0, 10, []string{"a: disk full"}, a, b)
		a.markStopped(ctx)
		b.backups.err = errors.New("no such folder")
		minutes(t, at, 10, 30, []string{"no such folder"}, b)
		if err := a.deliverAlerts(ctx); err != nil || len(hook.got()) != 1 {
			t.Errorf("messages %v (%v)", hook.got(), err)
		}
	})
}

// Two servers that see the same at the same time tell it once.
func TestAlertRaisedOnce(t *testing.T) {
	ctx := context.Background()
	svc, hook, _ := alertService(t)
	var raised atomic.Int32
	var wg sync.WaitGroup
	raise := func(a *store.Alert) {
		wg.Go(func() {
			ok, err := svc.Store.RaiseAlert(ctx, a)
			if err != nil {
				t.Error(err)
			}
			if ok {
				raised.Add(1)
			}
		})
	}
	for i := range 8 {
		raise(&store.Alert{Kind: AlertLocked, RaisedAt: 1, Server: strconv.Itoa(i)})
		raise(&store.Alert{Kind: AlertBackup, RaisedAt: 1, Server: strconv.Itoa(i % 2), Own: true})
	}
	wg.Wait()
	if n := raised.Load(); n != 3 {
		t.Errorf("%d alerts", n)
	}
	mkChannel(t, svc, ChannelInput{Format: webhook.FormatSlack, Target: hook.address()})
	a := &store.Alert{Kind: AlertOffline, Subject: "x", RaisedAt: 1}
	if ok, err := svc.Store.RaiseAlert(ctx, a); !ok || err != nil {
		t.Fatal(ok, err)
	}
	a.ResolvedAt = 2
	for range 2 {
		if err := svc.Store.ResolveAlert(ctx, a, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.deliverAlerts(ctx); err != nil || len(hook.got()) != 2 {
		t.Errorf("messages %v (%v)", hook.got(), err)
	}
}

// What a server answered can be anything: it is recorded, and holds up no
// other message.
func TestAlertTexts(t *testing.T) {
	ctx := context.Background()
	for name, text := range map[string]string{"latin1": "ung\xfcltig", "nul": "a\x00b", "long": strings.Repeat("x", 70000)} {
		t.Run(name, func(t *testing.T) {
			svc, _, rec := alertService(t)
			c := mkChannel(t, svc, ChannelInput{Format: store.AlertEmail, Target: "admin@example.com"})
			now := time.Now()
			for range 2 {
				svc.backups.err = errors.New(text)
				if err := svc.checkAlerts(ctx, now); err != nil {
					t.Fatal(err)
				}
			}
			open, err := svc.Store.OpenAlerts(ctx)
			if err != nil || len(open) != 1 || !utf8.ValidString(open[0].Detail) || len(open[0].Detail) > 4000 {
				t.Fatalf("%d open, %v", len(open), err)
			}
			if store.AlertText(text) != open[0].Detail {
				t.Error("the detail is written again at each check")
			}
			_, m, err := svc.Store.TakeAlertMessage(ctx, c.ID, now.Unix(), noWait)
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.Store.AlertMessageFailed(ctx, c, m, now.Unix(), now.Unix(), text); err != nil {
				t.Fatal(err)
			}
			if c, err = svc.Store.GetAlertChannel(ctx, c.ID); err != nil || c.FailedAt == 0 || !utf8.ValidString(c.Error) || len(c.Error) > 1000 {
				t.Errorf("not recorded: %d bytes, %v", len(c.Error), err)
			}
			if err := svc.deliverAlerts(ctx); err != nil || len(rec.Messages()) != 1 {
				t.Errorf("%d messages, %v", len(rec.Messages()), err)
			}
		})
	}
}

// Of two servers that ran next to each other, the one that stays does not say
// that the problem of the one that stopped is solved: it cannot tell.
func TestAlertOfServerBeside(t *testing.T) {
	ctx := context.Background()
	a, b, hook, at := twoServers(t, 0)
	a.backups.err = errors.New("disk full")
	a.Cfg.Backup.Passphrase = "x"
	minutes(t, at, 0, 10, []string{"a: disk full"}, a, b)
	a.markStopped(ctx) // a stops; b, on another host, has no problem
	var open []string
	for d := 10 * time.Minute; d < 40*time.Minute; d += 30 * time.Second {
		open = at(d, b)
	}
	if len(open) != 0 {
		t.Errorf("still open: %q", open)
	}
	if err := b.deliverAlerts(ctx); err != nil { // of the problem alone
		t.Fatal(err)
	}
	if got := hook.got(); len(got) != 1 {
		t.Errorf("%d messages: %q", len(got), got)
	}
}

// The same when b ran next to a only for a moment: too short to record more
// than once that it runs.
func TestAlertOfServerBesideBriefly(t *testing.T) {
	ctx := context.Background()
	a, b, hook, at := twoServers(t, 0)
	b.backups.err = errors.New("disk full")
	a.Cfg.Backup.Passphrase = "x"
	at(0, a)
	if got := at(20*time.Second, a, b); !slices.Equal(got, []string{"b: disk full"}) {
		t.Fatalf("open: %q", got)
	}
	at(40*time.Second, a)
	b.markStopped(ctx)
	for d := time.Minute; d < 40*time.Minute; d += 30 * time.Second {
		at(d, a)
	}
	if err := a.deliverAlerts(ctx); err != nil { // of the problem alone
		t.Fatal(err)
	}
	if got := hook.got(); len(got) != 1 {
		t.Errorf("%d messages: %q", len(got), got)
	}
}
