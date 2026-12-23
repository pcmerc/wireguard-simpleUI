package core

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

func setupLink(t *testing.T, svc *Service, c *store.Client) string {
	t.Helper()
	by := &store.User{ID: "u", Username: "admin"}
	l, err := svc.CreateOneTimeLink(context.Background(), c, true, by, "")
	if err != nil || !l.Setup {
		t.Fatal(l, err)
	}
	return secure.HashToken(l.Token)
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
	hash := setupLink(t, svc, c)
	server, err := svc.ServerPublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ve *ValidationError
	for _, bad := range []string{"", "x", server, " " + server} {
		if _, ok, err := svc.SetupClient(ctx, hash, c, bad, ""); ok || !errors.As(err, &ve) {
			t.Errorf("%q: %v %v", bad, ok, err)
		}
	}
	taken := mkClient(t, svc, "laptop", "")
	if _, ok, err := svc.SetupClient(ctx, hash, c, taken.PublicKey, ""); ok || !errors.As(err, &ve) {
		t.Errorf("a key in use: %v %v", ok, err)
	}
	kp, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	configs, ok, err := svc.SetupClient(ctx, hash, c, kp.Public, "192.0.2.1")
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
	if !connected(t, svc, got) || connected(t, svc, &store.Client{PublicKey: before}) {
		t.Error("the new key is not the one that is served")
	}
	if _, ok, err := svc.SetupClient(ctx, hash, got, kp.Public, ""); ok || err != nil {
		t.Errorf("used twice: %v %v", ok, err)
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
	hash := setupLink(t, svc, c)
	kp, _ := wg.GenerateKeyPair()
	configs, ok, err := svc.SetupClient(ctx, hash, c, kp.Public, "")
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
	s, err := svc.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.DeviceKeysOnly = true
	if err := svc.SaveSettings(ctx, s); err != nil {
		t.Fatal(err)
	}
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
