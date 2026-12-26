package core

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/backup"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// Nothing is sent to a channel that is turned off, also not what waited.
func TestAlertChannelOff(t *testing.T) {
	ctx := context.Background()
	svc, hook, _ := alertService(t)
	c := mkChannel(t, svc, ChannelInput{Format: "json", Target: hook.address()})
	_, err := svc.Store.RaiseAlert(ctx, &store.Alert{Kind: AlertBackup, Detail: "x", RaisedAt: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	in := ChannelInput{Name: "x", Format: "json", Language: "en", Kinds: []string{AlertBackup}, Version: store.ChannelVersion(c)}
	if _, _, err := svc.SaveAlertChannel(ctx, c, in); err != nil {
		t.Fatal(err)
	}
	if err := svc.startSending(ctx); err != nil {
		t.Fatal(err)
	}
	svc.sending.wg.Wait()
	if len(hook.got()) != 0 {
		t.Error(hook.got())
	}
}

// Without an address, mail or base_url no link is made, and neither for an
// account that is disabled.
func TestNoLinkWithoutAWay(t *testing.T) {
	ctx := context.Background()
	svc, rec := mailService(t)
	by := &store.User{ID: "admin", Username: "admin"}
	u := &store.User{Username: "u", Role: "user", Email: "u@example.test", PasswordHash: "x"}
	if err := svc.Store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	none := func(what string, u *store.User) {
		t.Helper()
		if _, err := svc.SendAccountLink(ctx, u, by, "en"); !errors.Is(err, ErrMailUnavailable) {
			t.Errorf("%s: %v", what, err)
		}
		if at, err := svc.Store.LatestAccountToken(ctx, u.ID); err != nil || at != 0 {
			t.Errorf("%s: a link was made (%v)", what, err)
		}
	}
	off, bare := *u, *u
	off.Disabled, bare.Email = true, ""
	none("disabled", &off)
	none("no address", &bare)
	if err := svc.SendClientLink(ctx, &store.Client{ID: "x"}, false, by, "", "en"); !errors.Is(err, ErrMailUnavailable) {
		t.Errorf("a client without an address: %v", err)
	}
	selfService := func(on bool) {
		if _, _, err := svc.UpdateSettings(ctx, func(s *Settings) error { s.SelfServiceReset = on; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	selfService(false)
	if svc.RequestPasswordReset(ctx, u, "en") {
		t.Error("a reset, which is off")
	}
	selfService(true)
	base := svc.Cfg.BaseURL
	svc.Cfg.BaseURL = ""
	none("no base_url", u)
	if svc.RequestPasswordReset(ctx, u, "en") {
		t.Error("a reset without base_url")
	}
	svc.Cfg.BaseURL = base
	if !svc.RequestPasswordReset(ctx, u, "en") {
		t.Error("no reset")
	}
	waitMessages(t, rec, 1)
}

// What the settings may be.
func TestSettingsRanges(t *testing.T) {
	svc := mainService(t)
	for what, change := range map[string]func(*Settings){
		"port 0": func(s *Settings) { s.ListenPort = 0 }, "port 65536": func(s *Settings) { s.ListenPort = 65536 },
		"no address": func(s *Settings) { s.Addresses = nil }, "two IPv6": func(s *Settings) { s.Addresses = []string{"fd00:1::1/64", "fd00:2::1/64"} },
		"a small one": func(s *Settings) { s.Addresses = []string{"fd00:1::1/127"} },
		"the network": func(s *Settings) { s.Addresses = []string{"10.8.0.0/24"} }, "a small one, IPv4": func(s *Settings) { s.Addresses = []string{"10.8.0.1/31"} },
		"unused 1": func(s *Settings) { s.UnusedDays, s.UnusedWarnDays = 1, 0 }, "location": func(s *Settings) { s.LocationName = strings.Repeat("x", MaxLocationName+1) },
		"keepalive -1": func(s *Settings) { s.PersistentKeepalive = -1 }, "keepalive 65536": func(s *Settings) { s.PersistentKeepalive = 65536 },
		"isolation without rules": func(s *Settings) { s.FirewallBackend, s.ClientIsolation = firewall.BackendNone, true },
		"interface":               func(s *Settings) { s.WANInterface = "eth0; reboot" },
		"links 0":                 func(s *Settings) { s.OneTimeLinkHours = 0 }, "links 721": func(s *Settings) { s.OneTimeLinkHours = 721 },
		"quota -2": func(s *Settings) { s.DefaultUserQuota = -2 }, "quota 10001": func(s *Settings) { s.DefaultUserQuota = 10001 },
		"2fa": func(s *Settings) { s.Require2FARoles = []string{"root"} }, "passkey": func(s *Settings) { s.RequirePasskeyRoles = []string{"root"} },
		"data -1": func(s *Settings) { s.BandwidthWarnPercent = -1 }, "data 100": func(s *Settings) { s.BandwidthWarnPercent = 100 },
		"invite 0": func(s *Settings) { s.InviteLinkHours = 0 }, "invite 721": func(s *Settings) { s.InviteLinkHours = 721 },
		"expiry -1": func(s *Settings) { s.ExpiryWarningDays = -1 }, "expiry 91": func(s *Settings) { s.ExpiryWarningDays = 91 },
		"offline 0": func(s *Settings) { s.WorkerOfflineHours = 0 }, "offline 721": func(s *Settings) { s.WorkerOfflineHours = 721 },
	} {
		if _, _, err := svc.UpdateSettings(t.Context(), func(s *Settings) error { change(s); return nil }); err == nil {
			t.Errorf("%s: saved", what)
		}
	}
	for _, pw := range []string{"a\nb", "a\rb", strings.Repeat("x", 513)} {
		if _, _, err := svc.UpdateSettings(t.Context(), func(s *Settings) error {
			return svc.SetSMTP(s, SMTPSettings{Host: "localhost", From: "a@example.test", Security: mail.SecurityNone}, pw, false)
		}); err == nil {
			t.Errorf("password %.5q: saved", pw)
		}
	}
}

// What a client may be.
func TestClientRanges(t *testing.T) {
	svc := mainService(t)
	s, err := svc.Settings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	taken := mkClient(t, svc, "taken", "")
	key := func() string { return genKeys(t).Public }
	for what, change := range map[string]func(*ClientInput){
		"no name": func(in *ClientInput) { in.Name = " " }, "a key": func(in *ClientInput) { in.PublicKey = "x" },
		"the server's key":     func(in *ClientInput) { in.PublicKey = mustServerPub(t.Context(), svc) },
		"a key in use":         func(in *ClientInput) { in.PublicKey = taken.PublicKey },
		"an address in use":    func(in *ClientInput) { in.Addresses = taken.Addresses[:1] },
		"the server's address": func(in *ClientInput) { a, _, _ := strings.Cut(s.Addresses[0], "/"); in.Addresses = []string{a + "/32"} },
		"a network":            func(in *ClientInput) { in.Addresses = []string{"10.8.0.0/28"} },
		"elsewhere":            func(in *ClientInput) { in.Addresses = []string{"192.0.2.7/32"} },
		"two":                  func(in *ClientInput) { in.Addresses = []string{"10.8.0.77/32", "10.8.0.78/32"} },
		"dns":                  func(in *ClientInput) { in.DNS = []string{"a b"} },
		"mtu":                  func(in *ClientInput) { in.MTU = 1279 }, "mtu 9001": func(in *ClientInput) { in.MTU = 9001 },
		"keepalive": func(in *ClientInput) { in.Keepalive = -2 }, "keepalive 65536": func(in *ClientInput) { in.Keepalive = 65536 },
		"expiry": func(in *ClientInput) { in.ExpiresAt = -1 }, "group": func(in *ClientInput) { in.GroupID = "x" },
		"email": func(in *ClientInput) { in.Email = "a@example.test\nBcc: b@example.test" },
		"notes": func(in *ClientInput) { in.Notes = "a\x00b" }, "long notes": func(in *ClientInput) { in.Notes = strings.Repeat("x", 100000) },
		"many rules": func(in *ClientInput) {
			in.FilterEnabled, in.FilterRules = true, slices.Repeat([]string{"10.0.0.1/32"}, 10000)
		},
	} {
		in := ClientInput{Name: "x", Enabled: true, Keepalive: -1, PublicKey: key()}
		change(&in)
		if c, err := svc.CreateClient(t.Context(), in, ""); err == nil {
			b, _ := json.Marshal(c)
			t.Errorf("%s: made %.300s", what, b)
		}
	}
}

// Only the record of a process of this host, of this start and in this
// container that is gone is one that stopped.
func TestStoppedOnlyHere(t *testing.T) {
	host, space := Here()
	if host == "" || space == "" {
		t.Skip("no /proc")
	}
	gone := 1 << 22 // more than a process id can be by default
	for what, c := range map[string]struct {
		in   store.Instance
		want bool
	}{
		"gone": {store.Instance{Host: host, Space: space, PID: gone + 7}, true}, "this one": {store.Instance{Host: host, Space: space, PID: os.Getpid()}, true},
		"running": {store.Instance{Host: host, Space: space, PID: os.Getppid()}, false}, "no id": {store.Instance{Host: host, Space: space}, false},
		"another host": {store.Instance{Host: host + "x", Space: space, PID: gone + 7}, false}, "another start": {store.Instance{Host: host, Space: "x", PID: gone + 7}, false},
		"no start": {store.Instance{Host: host, PID: gone + 7}, false},
	} {
		if got := Stopped(&c.in); got != c.want {
			t.Errorf("%s: %v", what, got)
		}
	}
}

// Without its key a server makes no backup, and after the clock was set back
// it goes by the files that are there.
func TestScheduledBackupWithout(t *testing.T) {
	ctx := context.Background()
	svc := backupService(t)
	svc.Cfg.Backup.Dir, svc.Cfg.Backup.Passphrase, svc.Cfg.Backup.Interval, svc.Cfg.Backup.Keep = t.TempDir(), "Shot-Test-Pass-2026!", 24*time.Hour, 5
	key := svc.Master
	svc.Master = nil
	now := time.Now()
	n := func() int { f, _ := backup.List(svc.Cfg.Backup.Dir, now); return len(f) }
	if svc.scheduledBackup(ctx, now); n() != 0 {
		t.Error("made without the key")
	}
	svc.Master = key
	svc.backups.last = now.Add(1000 * time.Hour)
	if svc.scheduledBackup(ctx, now); n() != 1 {
		t.Errorf("%d", n())
	}
}

// A client that expired is served nowhere, also while it could not be
// disabled yet. At the main server a client keeps the preshared key that its
// device has.
func TestServedWithoutExpired(t *testing.T) {
	ctx := t.Context()
	svc := mainService(t)
	g := mkGroup(t, svc, "all")
	stays, ends := mkClient(t, svc, "stays", g.ID), mkClient(t, svc, "ends", g.ID)
	fra := join(t, svc, mkLocation(t, svc, "fra", g.ID), pinOf("a"))
	served := func(what string, want int) {
		t.Helper()
		here, err := svc.MainSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		there, err := svc.LocationSnapshot(ctx, fra)
		if err != nil {
			t.Fatal(err)
		}
		keys, _, err := svc.servedKeys(ctx, fra)
		if err != nil {
			t.Fatal(err)
		}
		if len(here.Peers) != want || len(there.Peers) != want || len(keys) != want {
			t.Errorf("%s: %d here, %d there, %d keys; want %d", what, len(here.Peers), len(there.Peers), len(keys), want)
		}
		for _, p := range here.Peers {
			if p.PublicKey != stays.PublicKey {
				continue
			}
			if psk, err := svc.Box.OpenString(stays.PresharedKey, aadPSK(stays.ID)); err != nil || p.PresharedKey != psk {
				t.Errorf("%s: the preshared key at the main server is another one (%v)", what, err)
			}
		}
	}
	served("before", 2)
	version := store.ClientVersion(ends, nil)
	ends.ExpiresAt = time.Now().Add(-time.Minute).Unix()
	if err := svc.Store.UpdateClient(ctx, ends, version); err != nil {
		t.Fatal(err)
	}
	if c, err := svc.Store.GetClient(ctx, ends.ID); err != nil || !c.Enabled || c.ExpiresAt != ends.ExpiresAt {
		t.Fatalf("%+v, %v", c, err)
	}
	served("expired", 1)
}
