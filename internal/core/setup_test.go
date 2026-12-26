package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

func setupLink(t *testing.T, svc *Service, c *store.Client) *store.OneTimeLink {
	t.Helper()
	by := &store.User{ID: "u", Username: "admin"}
	l, err := svc.CreateOneTimeLink(context.Background(), c, true, by, "")
	if err != nil || !l.Setup {
		t.Fatal(l, err)
	}
	link, err := svc.Store.GetSetupLink(context.Background(), secure.HashToken(l.Token), time.Now().Unix(), time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	return link
}

// The server never has the private key of a device that makes its own.
func TestSetupClient(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	c, err := svc.CreateClient(ctx, ClientInput{Name: "phone", Enabled: true, Keepalive: -1, DeviceKey: true, PresharedKey: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	if !c.KeyPending || c.PrivateKey != "" || !wg.ValidKey(c.PublicKey) {
		t.Fatalf("%+v", c)
	}
	before := c.PublicKey
	link := setupLink(t, svc, c)
	server, err := svc.ServerPublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ve *ValidationError
	for _, bad := range []string{"", "x", server, " " + server, c.PublicKey} {
		if _, ok, err := svc.SetupClient(ctx, link, c, bad, ""); ok || !errors.As(err, &ve) {
			t.Errorf("%q: %v %v", bad, ok, err)
		}
	}
	taken := mkClient(t, svc, "laptop", "")
	if _, ok, err := svc.SetupClient(ctx, link, c, taken.PublicKey, ""); ok || !errors.As(err, &ve) {
		t.Errorf("a key in use: %v %v", ok, err)
	}
	kp, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	configs, ok, err := svc.SetupClient(ctx, link, c, kp.Public, "192.0.2.1")
	if err != nil || !ok || len(configs) != 1 {
		t.Fatal(configs, ok, err)
	}
	text := configs[0].Text
	if strings.Count(text, wg.PrivateKeyPlaceholder) != 1 || !strings.Contains(text, "PresharedKey = ") {
		t.Error(text)
	}
	got, err := svc.Store.GetClient(ctx, c.ID)
	if err != nil || got.PublicKey != kp.Public || got.KeyPending || got.Managed() {
		t.Fatalf("%+v %v", got, err)
	}
	// The old key works for another moment: the answer may come that way.
	if connected(t, svc, got) || !connected(t, svc, &store.Client{PublicKey: before}) {
		t.Error("applied before the device has its answer")
	}
	defer func(d time.Duration) { setupGrace = d }(setupGrace)
	setupGrace = 100 * time.Millisecond
	run, stop := context.WithCancel(ctx)
	defer stop()
	go svc.RunBackground(run)
	for end := time.Now().Add(10 * time.Second); !connected(t, svc, got) || connected(t, svc, &store.Client{PublicKey: before}); {
		if time.Now().After(end) {
			t.Fatal("the new key is not the one that is served")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A server that stops right after a setup, or a request that ends before it
// is known to be done, does not leave the old key in place.
func TestSetupAppliedLate(t *testing.T) {
	ctx := context.Background()
	kp, _ := wg.GenerateKeyPair()
	for _, how := range []string{"stopped", "asked again"} {
		svc := mainService(t)
		c := mkClient(t, svc, "laptop", "")
		old := *c
		l := setupLink(t, svc, c)
		if how == "stopped" {
			if _, ok, err := svc.SetupClient(ctx, l, c, kp.Public, ""); err != nil || !ok {
				t.Fatal(ok, err)
			}
		} else {
			// The first request stored it, but does not know.
			if done, err := svc.Store.SetupClient(ctx, l.TokenHash, time.Now().Unix(), c, kp.Public, auditEntry(nil, "", "otl.setup", c.Name, "")); err != nil || !done {
				t.Fatal(done, err)
			}
			l.UsedAt = time.Now().Unix()
			if _, ok, err := svc.SetupClient(ctx, l, c, kp.Public, ""); err != nil || !ok {
				t.Fatal(ok, err)
			}
		}
		if !connected(t, svc, &old) {
			t.Error(how, "the old key ended at once")
		}
		svc.Shutdown(ctx)
		if connected(t, svc, &old) || !connected(t, svc, &store.Client{PublicKey: kp.Public}) {
			t.Error(how, "the old key still works")
		}
	}
}

// A device that lost the answer gets it again with the same key, for a while
// and as long as nothing else changed the client.
func TestSetupClientAgain(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	kp, _ := wg.GenerateKeyPair()
	other, _ := wg.GenerateKeyPair()
	setup := func(c *store.Client) *store.OneTimeLink {
		t.Helper()
		l := setupLink(t, svc, c)
		if _, ok, err := svc.SetupClient(ctx, l, c, kp.Public, ""); err != nil || !ok {
			t.Fatal(ok, err)
		}
		return l
	}
	again := func(l *store.OneTimeLink, c *store.Client, key string, want bool) string {
		t.Helper()
		// As it was read before the first request was done, and after.
		var text string
		for _, used := range []int64{0, time.Now().Unix()} {
			l := *l
			l.UsedAt = used
			configs, ok, err := svc.SetupClient(ctx, &l, c, key, "")
			if err != nil || ok != want || ok != (len(configs) == 1) {
				t.Fatalf("used=%d: %v %v %v", used, configs, ok, err)
			}
			if ok {
				text = configs[0].Text
			}
		}
		return text
	}
	c := mkClient(t, svc, "laptop", "")
	stale := *c
	l := setup(c)
	if text := again(l, c, kp.Public, true); strings.Count(text, wg.PrivateKeyPlaceholder) != 1 {
		t.Error(text)
	}
	again(l, c, other.Public, false) // whoever else has the link
	// What changed since is in it.
	in := InputFromClient(&stale)
	in.Name, in.Addresses = "renamed", []string{"10.8.0.77/32"}
	cur, err := svc.Store.GetClient(ctx, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	in.Version = store.ClientVersion(cur, nil)
	if err := svc.UpdateClient(ctx, cur, in); err != nil {
		t.Fatal(err)
	}
	if text := again(l, &stale, kp.Public, true); !strings.Contains(text, "10.8.0.77/32") {
		t.Error(text)
	}
	if _, n, err := svc.Store.ListAudit(ctx, store.AuditFilter{Actions: []string{"otl.setup"}}, 1, 0); err != nil || n != 5 {
		t.Errorf("%d entries (%v)", n, err)
	}
	// Not any more once it was a while ago, the client is off, or its
	// secrets were replaced.
	storetest.Exec(t, svc.Store, fmt.Sprintf("UPDATE one_time_links SET used_at = %d WHERE used_at > 0", time.Now().Add(-SetupAgain).Unix()-1))
	again(l, c, kp.Public, false)
	storetest.Exec(t, svc.Store, fmt.Sprintf("UPDATE one_time_links SET used_at = %d WHERE used_at > 0", time.Now().Unix()))
	again(l, c, kp.Public, true)
	if err := svc.Store.SetClientEnabled(ctx, cur, false); err != nil {
		t.Fatal(err)
	}
	again(l, c, kp.Public, false)
	if err := svc.Store.SetClientEnabled(ctx, cur, true); err != nil {
		t.Fatal(err)
	}
	again(l, c, kp.Public, true)
	if err := svc.SetPresharedKey(ctx, cur, true); err != nil {
		t.Fatal(err)
	}
	again(l, c, kp.Public, false)
}

// The setting that keeps private keys off the server counts as it is when a
// key is stored, not as it was when that began.
func TestDeviceKeysOnlyMeanwhile(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	c := mkClient(t, svc, "old", "")
	svc.syncMu.Lock()
	var wait sync.WaitGroup
	wait.Go(func() { changeSettings(t, svc, func(s *Settings) { s.DeviceKeysOnly = true }) })
	time.Sleep(200 * time.Millisecond)
	if s, err := svc.Settings(ctx); err != nil || s.DeviceKeysOnly {
		t.Fatal("the settings were stored while a key may be: ", s.DeviceKeysOnly, err)
	}
	svc.syncMu.Unlock()
	wait.Wait()

	changeSettings(t, svc, func(s *Settings) { s.DeviceKeysOnly = false })
	svc.syncMu.Lock()
	var made *store.Client
	var createErr, rotateErr error
	wait.Go(func() {
		made, createErr = svc.CreateClientNoSync(ctx, ClientInput{Name: "new", Enabled: true, Keepalive: -1}, "")
	})
	wait.Go(func() { rotateErr = svc.RotateKeys(ctx, c, "") })
	time.Sleep(200 * time.Millisecond) // both wait for the lock
	s, err := svc.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.DeviceKeysOnly = true
	if err := svc.SaveSettingsRaw(ctx, s); err != nil {
		t.Fatal(err)
	}
	svc.syncMu.Unlock()
	wait.Wait()
	if createErr != nil || made.Managed() || !made.KeyPending {
		t.Errorf("%+v %v", made, createErr)
	}
	if !errors.Is(rotateErr, ErrDeviceKeysOnly) {
		t.Error(rotateErr)
	}
}

// A device that gets a key of its own leaves none on the server.
func TestSetupManagedClient(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	c := mkClient(t, svc, "laptop", "")
	if !c.Managed() || c.KeyPending {
		t.Fatalf("%+v", c)
	}
	l, err := svc.CreateOneTimeLink(ctx, c, false, &store.User{ID: "u"}, "")
	if err != nil || l.Setup {
		t.Fatal(l, err)
	}
	link := setupLink(t, svc, c)
	kp, _ := wg.GenerateKeyPair()
	configs, ok, err := svc.SetupClient(ctx, link, c, kp.Public, "")
	if err != nil || !ok || len(configs) != 1 || !strings.Contains(configs[0].Text, wg.PrivateKeyPlaceholder) {
		t.Fatal(configs, ok, err)
	}
	if got, err := svc.Store.GetClient(ctx, c.ID); err != nil || got.PrivateKey != "" {
		t.Errorf("%+v %v", got, err)
	}
	e, _, err := svc.Store.ListAudit(ctx, store.AuditFilter{}, 1, 0)
	if err != nil || len(e) != 1 || e[0].Action != "otl.setup" || !strings.Contains(e[0].Details, "deleted") {
		t.Errorf("%+v %v", e, err)
	}
}

// With the setting on, no private key is made or kept here any more.
func TestDeviceKeysOnly(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	old := mkClient(t, svc, "old", "")
	own, _ := wg.GenerateKeyPair()
	device, err := svc.CreateClient(ctx, ClientInput{Name: "router", Enabled: true, Keepalive: -1, PublicKey: own.Public}, "")
	if err != nil {
		t.Fatal(err)
	}
	changeSettings(t, svc, func(s *Settings) { s.DeviceKeysOnly = true })
	c := mkClient(t, svc, "new", "")
	if !c.KeyPending || c.Managed() {
		t.Errorf("%+v", c)
	}
	for _, x := range []*store.Client{old, c, device} {
		if err := svc.RotateKeys(ctx, x, ""); !errors.Is(err, ErrDeviceKeysOnly) {
			t.Errorf("%s: %v", x.Name, err)
		}
	}
	// A device with a key of its own can still be sent its configuration.
	for _, x := range []*store.Client{old, c, device} {
		l, err := svc.CreateOneTimeLink(ctx, x, false, &store.User{ID: "u"}, "")
		if err != nil || l.Setup != (x != device) {
			t.Errorf("%s: %+v %v", x.Name, l, err)
		}
	}
	if err := svc.RotateKeys(ctx, c, own.Private); err != nil { // any valid key
		t.Error(err)
	}
	if got, err := svc.Store.GetClient(ctx, c.ID); err != nil || got.KeyPending || got.Managed() {
		t.Errorf("%+v %v", got, err)
	}
}

// The web server goes on after a panic in a request: one while a client is
// saved leaves nothing locked, or nobody could be disconnected any more.
func TestPanicWhileSaving(t *testing.T) {
	ctx := t.Context()
	svc := mainService(t)
	c := mkClient(t, svc, "old", "")
	mkClient(t, svc, "other", "")
	in := ClientInput{Name: "new", Enabled: true, Keepalive: -1, MaySee: func(*store.Client) bool { panic("in between") }}
	edit := in
	edit.Name, edit.Version, edit.Addresses = "old", store.ClientVersion(c, nil), c.Addresses
	for what, save := range map[string]func(){
		"new":  func() { _, _ = svc.CreateClientNoSync(ctx, in, "") },
		"edit": func() { cp := *c; _ = svc.UpdateClient(ctx, &cp, edit) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("%s: no panic", what)
				}
			}()
			save()
		}()
		done := make(chan error, 1)
		go func() {
			_, err := svc.SetClientsEnabled(ctx, []*store.Client{c}, what == "edit", nil)
			done <- err
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("%s: %v", what, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: a change waits for good", what)
		}
	}
}
