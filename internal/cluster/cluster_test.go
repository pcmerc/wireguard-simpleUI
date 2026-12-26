package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

var quiet = slog.New(slog.DiscardHandler)

func newBox(t *testing.T) *secure.Box {
	t.Helper()
	b, err := secure.NewBox(secure.RandomBytes(secure.MasterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mockDevice(t *testing.T, name string) wg.Device {
	t.Helper()
	dev, err := wg.NewDevice("mock", name, filepath.Join(t.TempDir(), "run"), false, quiet)
	if err != nil {
		t.Fatal(err)
	}
	return dev
}

// mainSetup is a main server with its worker API on a loopback port.
type mainSetup struct {
	svc   *core.Service
	srv   *Server
	id    *Identity
	addr  string
	group *store.Group
}

// newMain starts a main server; opts change its Server before it serves.
func newMain(t *testing.T, opts ...func(*Server)) *mainSetup {
	t.Helper()
	ctx := context.Background()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.WireGuard.Implementation = "mock"
	cfg.Bootstrap.AdminPassword = "Test-Passw0rd-123"
	cfg.Bootstrap.Endpoint = "vpn.example.com"
	cfg.Cluster.Mode = config.ModeMain
	dev := mockDevice(t, "wg0")
	svc := &core.Service{
		Cfg: cfg, Store: storetest.Open(t), Box: newBox(t), Device: dev,
		Collector: wg.NewCollector(dev, time.Second, time.Hour, quiet),
		Firewall:  firewall.NewManager(firewall.NewMemoryRunner(), quiet), Log: quiet,
	}
	if err := svc.Init(ctx); err != nil {
		t.Fatal(err)
	}
	id, err := LoadOrCreateMain(ctx, svc.Store, svc.Box)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(svc, quiet)
	srv.LongPoll = 300 * time.Millisecond
	// The test workers poll and report far more often than real ones.
	srv.requests = auth.NewRateLimiter(1 << 20)
	srv.addresses = auth.NewRateLimiter(1 << 20)
	for _, o := range opts {
		o(srv)
	}
	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.TLS = TLSConfig(id)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	g := &store.Group{Name: "staff", ClientQuota: -1}
	if err := svc.Store.CreateGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	return &mainSetup{svc: svc, srv: srv, id: id, addr: strings.TrimPrefix(ts.URL, "https://"), group: g}
}

func (m *mainSetup) location(t *testing.T, name string) *store.Location {
	t.Helper()
	ctx := context.Background()
	s, _ := m.svc.Settings(ctx)
	ls := core.NewLocationSettings(s)
	ls.Endpoint = name + ".example.com"
	ls.FirewallBackend = firewall.BackendNFTables
	l, err := m.svc.CreateLocation(ctx, name, true, ls, []string{m.group.ID})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (m *mainSetup) token(t *testing.T, l *store.Location) string {
	t.Helper()
	secret, _, err := m.svc.CreateJoinToken(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := EncodeToken(m.addr, secret, m.id.Cert)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (m *mainSetup) client(t *testing.T, name string) *store.Client {
	t.Helper()
	c, err := m.svc.CreateClient(context.Background(), core.ClientInput{Name: name, Enabled: true, Keepalive: -1, GroupID: m.group.ID, PresharedKey: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newWorker(t *testing.T, dir string, box *secure.Box, token string) *Worker {
	t.Helper()
	dev := mockDevice(t, "wg1")
	return &Worker{
		DataDir: dir, Box: box, Device: dev, Applier: &core.Applier{Device: dev, Firewall: firewall.NewManager(firewall.NewMemoryRunner(), quiet)},
		Implementation: "mock", Version: "0.7.0-test", JoinToken: token, StatsInterval: 50 * time.Millisecond, Log: quiet,
		retry: 20 * time.Millisecond, tick: 50 * time.Millisecond, boot: noBoot,
	}
}

// noBoot is the boot clock of a host without one. The tests that use it,
// the default, see each start as a start in another boot: only the time
// saved ahead and the wall clock count the time between runs.
func noBoot() (string, time.Duration, bool) { return "", 0, false }

// start runs w until the test ends and returns its result channel.
func start(t *testing.T, w *Worker) <-chan error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the worker did not stop")
		}
	})
	return done
}

func peersOf(t *testing.T, dev wg.Device) []string {
	t.Helper()
	ps, err := dev.Peers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range ps {
		out = append(out, p.PublicKey)
	}
	slices.Sort(out)
	return out
}

func keys(cs ...*store.Client) []string {
	out := []string{}
	for _, c := range cs {
		out = append(out, c.PublicKey)
	}
	slices.Sort(out)
	return out
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A certificate does not go by the clock of the host that made it, which can
// be wrong when it starts for the first time. One whose own clock is wrong
// trusts none.
func TestCertificateDates(t *testing.T) {
	for _, main := range []bool{true, false} {
		id, err := NewIdentity(main)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(id.Cert)
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(cert)
		for year, want := range map[int]bool{1970: false, 2024: false, 2025: true, 2026: true, 2076: true, 2099: true, 2101: false} {
			_, err := cert.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: time.Date(year, 6, 1, 0, 0, 0, 0, time.UTC), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
			if (err == nil) != want {
				t.Errorf("main %t in %d: %v", main, year, err)
			}
		}
	}
}

func TestToken(t *testing.T) {
	main, _ := NewIdentity(true)
	worker, _ := NewIdentity(false)
	secret := secure.RandomBytes(core.JoinSecretLen)
	tok, err := EncodeToken("vpn.example.com:5001", secret, main.Cert)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeToken("  " + tok + "\n")
	if err != nil || got.Address != "vpn.example.com:5001" || string(got.Secret) != string(secret) || string(got.Cert) != string(main.Cert) {
		t.Fatalf("decode: %+v %v", got, err)
	}
	if _, err := EncodeToken("[2001:db8::1]:5001", secret, main.Cert); err != nil {
		t.Fatal(err)
	}
	for name, addr := range map[string]string{"no port": "vpn.example.com", "bad host": "a b:1", "long": strings.Repeat("a", 250) + ".com:1"} {
		if _, err := EncodeToken(addr, secret, main.Cert); err == nil {
			t.Errorf("%s: encoded", name)
		}
	}
	if _, err := EncodeToken("a.example:1", secret[:5], main.Cert); err == nil {
		t.Error("short secret encoded")
	}
	raw := strings.TrimPrefix(tok, tokenPrefix)
	b, _ := base64.RawURLEncoding.DecodeString(raw)
	workerTok := func() string {
		bb := append([]byte{}, b[:1+len("vpn.example.com:5001")+core.JoinSecretLen]...)
		return tokenPrefix + base64.RawURLEncoding.EncodeToString(append(bb, worker.Cert...))
	}()
	for name, s := range map[string]string{
		"empty":            "",
		"no prefix":        raw,
		"other version":    "wgsjoin2." + raw,
		"not base64":       tokenPrefix + "!!!",
		"truncated":        tokenPrefix + raw[:40],
		"bad length":       tokenPrefix + base64.RawURLEncoding.EncodeToString(append([]byte{250}, b[1:]...)),
		"broken cert":      tokenPrefix + base64.RawURLEncoding.EncodeToString(b[:len(b)-10]),
		"worker cert":      workerTok,
		"too long":         tokenPrefix + strings.Repeat("A", 5000),
		"trailing garbage": tok + "x y",
	} {
		if _, err := DecodeToken(s); !errors.Is(err, ErrToken) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMainIdentity(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	box := newBox(t)
	a, err := LoadOrCreateMain(ctx, st, box)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreateMain(ctx, st, box)
	if err != nil || a.Pin() != b.Pin() || string(a.Cert) != string(b.Cert) {
		t.Fatalf("identity changed: %v", err)
	}
	sealed, _, _ := st.GetSetting(ctx, settingKey)
	if strings.Contains(sealed, base64.StdEncoding.EncodeToString(a.Key.Seed())) {
		t.Fatal("the key is stored in the clear")
	}
	if _, err := LoadOrCreateMain(ctx, st, newBox(t)); err == nil {
		t.Fatal("loaded with another secret key")
	}
	other, _ := NewIdentity(true)
	if err := st.SetSetting(ctx, settingCert, base64.StdEncoding.EncodeToString(other.Cert)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateMain(ctx, st, box); err == nil {
		t.Fatal("loaded a certificate of another key")
	}
}

// Main servers that start for the first time at the same moment go on with
// one identity, and what an interrupted start left does not stay in the way.
func TestMainIdentityTogether(t *testing.T) {
	ctx := context.Background()
	st := storetest.Open(t)
	box := newBox(t)
	for round := range 10 {
		storetest.Exec(t, st, `DELETE FROM app_settings`)
		if round%2 == 1 {
			if err := st.SetSetting(ctx, settingCert, "of an interrupted one"); err != nil {
				t.Fatal(err)
			}
		}
		var ids [4]*Identity
		var wg sync.WaitGroup
		for i := range ids {
			wg.Go(func() {
				var err error
				if ids[i], err = LoadOrCreateMain(ctx, st, box); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		stored, err := LoadOrCreateMain(ctx, st, box)
		if err != nil {
			t.Fatal(err)
		}
		for i, id := range ids {
			if id == nil || !bytes.Equal(id.Cert, stored.Cert) || !bytes.Equal(id.Key, stored.Key) {
				t.Errorf("round %d: server %d has an identity that is not stored", round, i)
			}
		}
	}
}

// A worker only talks to the main server whose certificate its token has,
// and the main server only to workers it knows.
func TestTLSPinning(t *testing.T) {
	m := newMain(t)
	if c := TLSConfig(m.id); c.MinVersion != tls.VersionTLS13 || !c.SessionTicketsDisabled || c.ClientAuth != tls.RequireAnyClientCert {
		t.Fatalf("TLS configuration %+v", c)
	}
	impostor, _ := NewIdentity(true)
	l := m.location(t, "fra")
	secret, _, _ := m.svc.CreateJoinToken(context.Background(), l)
	tok, _ := EncodeToken(m.addr, secret, impostor.Cert)
	w := newWorker(t, t.TempDir(), newBox(t), tok)
	w.retry = time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := w.Run(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if got, _ := m.svc.Store.GetLocation(context.Background(), l.ID); got.Joined() {
		t.Fatal("joined a main server with another certificate")
	}

	// Without a known certificate the API refuses.
	id, _ := NewIdentity(false)
	client, _ := newClient(m.id.Cert, id)
	resp, err := client.Get("https://" + m.addr + pathConfig)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown worker: %d", resp.StatusCode)
	}
	// Without any certificate the handshake fails.
	plain := &http.Client{Transport: &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}}
	plain.Transport.(*http.Transport).TLSClientConfig.Certificates = nil
	if resp, err := plain.Get("https://" + m.addr + pathConfig); err == nil {
		resp.Body.Close()
		t.Fatal("the API answered without a client certificate")
	}
	// TLS 1.2 is refused.
	old := client.Transport.(*http.Transport).TLSClientConfig.Clone()
	old.MinVersion, old.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	if resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: old}}).Get("https://" + m.addr + pathConfig); err == nil {
		resp.Body.Close()
		t.Fatal("the API accepted TLS 1.2")
	}
}

func TestWorker(t *testing.T) {
	ctx := context.Background()
	m := newMain(t)
	l := m.location(t, "fra")
	a := m.client(t, "a")
	tok := m.token(t, l)
	dir := t.TempDir()
	box := newBox(t)
	w := newWorker(t, dir, box, tok)
	start(t, w)
	eventually(t, "the worker serves a", func() bool { return slices.Equal(peersOf(t, w.Device), keys(a)) })
	l, _ = m.svc.Store.GetLocation(ctx, l.ID)
	if !l.Joined() || l.AppVersion != "0.7.0-test" || l.Implementation != "mock" {
		t.Fatalf("location after join: %+v", l)
	}

	// Changes reach the worker at once.
	b := m.client(t, "b")
	eventually(t, "the worker serves a and b", func() bool { return slices.Equal(peersOf(t, w.Device), keys(a, b)) })
	if _, err := m.svc.SetClientsEnabled(ctx, []*store.Client{a}, false, nil); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the worker drops a", func() bool { return slices.Equal(peersOf(t, w.Device), keys(b)) })

	// Reports reach the main server.
	eventually(t, "the worker reports", func() bool {
		st, ok := m.svc.LocationStatusOf(l.ID)
		return ok && st.Online(time.Now()) && st.Applied != "" && st.Error == ""
	})
	eventually(t, "b's statistics at fra", func() bool {
		return slices.ContainsFunc(m.svc.PeerStatsAt(b.PublicKey), func(s core.LocationStat) bool { return s.Location == l.ID })
	})

	// The state on disk is sealed and private.
	raw, err := os.ReadFile(filepath.Join(dir, StateFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), b.PublicKey) || strings.Contains(string(raw), "wg_key") {
		t.Fatal("the worker state is not encrypted")
	}
	if fi, _ := os.Stat(filepath.Join(dir, StateFile)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v", fi.Mode())
	}

	// The token works once.
	w2 := newWorker(t, t.TempDir(), newBox(t), tok)
	if err := w2.Run(ctx); err == nil || !strings.Contains(err.Error(), "invalid, used or expired") {
		t.Fatalf("second use of a token: %v", err)
	}

	// Deleting the location makes the worker drop every client.
	if err := m.svc.DeleteLocation(ctx, l); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a removed worker drops its clients", func() bool { return len(peersOf(t, w.Device)) == 0 })
	w.mu.Lock()
	revoked := w.st.Revoked
	w.mu.Unlock()
	if !revoked {
		t.Fatal("the worker does not know it was removed")
	}
}

// A new token moves a worker to another location; it keeps its WireGuard
// key, and the location's old worker is refused.
func TestWorkerRejoin(t *testing.T) {
	ctx := context.Background()
	m := newMain(t)
	l := m.location(t, "fra")
	a := m.client(t, "a")
	dir, box := t.TempDir(), newBox(t)

	old := newWorker(t, t.TempDir(), newBox(t), m.token(t, l))
	start(t, old)
	eventually(t, "the old worker serves a", func() bool { return slices.Equal(peersOf(t, old.Device), keys(a)) })

	w := newWorker(t, dir, box, m.token(t, l))
	ctx1, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx1) }()
	eventually(t, "the new worker serves a", func() bool { return slices.Equal(peersOf(t, w.Device), keys(a)) })
	eventually(t, "the old worker drops a", func() bool { return len(peersOf(t, old.Device)) == 0 })
	cancel()
	<-done
	first, _ := m.svc.Store.GetLocation(ctx, l.ID)

	// Restarting with the same token does not join again.
	w = newWorker(t, dir, box, w.JoinToken)
	start(t, w)
	eventually(t, "the restarted worker serves a", func() bool { return slices.Equal(peersOf(t, w.Device), keys(a)) })
	if got, _ := m.svc.Store.GetLocation(ctx, l.ID); got.TLSPin != first.TLSPin {
		t.Fatal("a restart joined again")
	}

	// A new token joins again, keeping the WireGuard key.
	w2 := newWorker(t, dir, box, m.token(t, l))
	w2.Device = w.Device
	ctx2, cancel2 := context.WithCancel(ctx)
	defer cancel2()
	go func() { _ = w2.Run(ctx2) }()
	eventually(t, "the worker joined again", func() bool {
		got, _ := m.svc.Store.GetLocation(ctx, l.ID)
		return got.TLSPin != first.TLSPin
	})
	if got, _ := m.svc.Store.GetLocation(ctx, l.ID); got.PublicKey != first.PublicKey {
		t.Fatal("rejoining changed the WireGuard key: client configs would break")
	}
}

// Without the main server a worker keeps its clients for the offline limit,
// even across a restart, and then disconnects them.
func TestWorkerOffline(t *testing.T) {
	m := newMain(t)
	l := m.location(t, "fra")
	a := m.client(t, "a")
	dir, box := t.TempDir(), newBox(t)
	w := newWorker(t, dir, box, m.token(t, l))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	eventually(t, "the worker serves a", func() bool { return slices.Equal(peersOf(t, w.Device), keys(a)) })
	cancel()
	<-done

	// Restart pointing at an address where nothing listens.
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	w = newWorker(t, dir, box, w.JoinToken)
	w.Main = "127.0.0.1:1"
	w.now = clock
	start(t, w)
	eventually(t, "the restarted worker serves a from its saved state", func() bool { return slices.Equal(peersOf(t, w.Device), keys(a)) })
	mu.Lock()
	now = now.Add(23 * time.Hour)
	mu.Unlock()
	time.Sleep(200 * time.Millisecond)
	if !slices.Equal(peersOf(t, w.Device), keys(a)) {
		t.Fatal("clients were dropped before the offline limit")
	}
	mu.Lock()
	now = now.Add(2 * time.Hour)
	mu.Unlock()
	eventually(t, "clients are dropped after the offline limit", func() bool { return len(peersOf(t, w.Device)) == 0 })
	if w.Health() != nil {
		t.Fatalf("health: %v", w.Health())
	}
}

func TestWorkerStartRefusals(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	w := newWorker(t, dir, newBox(t), "")
	if err := w.Run(ctx); err == nil || !strings.Contains(err.Error(), "JOIN_TOKEN") {
		t.Fatalf("no token: %v", err)
	}
	w = newWorker(t, dir, newBox(t), "not a token")
	if err := w.Run(ctx); err == nil {
		t.Fatal("a malformed token was accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, StateFile), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.Run(ctx); err == nil || !strings.Contains(err.Error(), "decrypt") {
		t.Fatalf("unreadable state: %v", err)
	}
}

// The API refuses oversized and malformed requests, and limits joins.
func TestServerLimits(t *testing.T) {
	m := newMain(t)
	id, _ := NewIdentity(false)
	client, _ := newClient(m.id.Cert, id)
	post := func(path, body string) int {
		resp, err := client.Post("https://"+m.addr+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := post(pathJoin, strings.Repeat("x", maxJoinBody+10)); got != http.StatusBadRequest {
		t.Fatalf("oversized join: %d", got)
	}
	if got := post(pathJoin, `{"secret":"AAAA"}`); got != http.StatusForbidden {
		t.Fatalf("bad secret: %d", got)
	}
	limited := false
	for range 20 {
		if post(pathJoin, `{}`) == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("joins are not rate limited")
	}
	if got := post(pathStatus, `{}`); got != http.StatusUnauthorized {
		t.Fatalf("status of an unknown worker: %d", got)
	}
}

// A worker that knows lists of rules gets those of its clients once; an
// earlier version gets the rules of each client.
func TestConfigLists(t *testing.T) {
	ctx := context.Background()
	m := newMain(t)
	l := m.location(t, "fra")
	client := joinedClient(t, m, m.token(t, l))
	r, err := m.svc.CreateResource(ctx, store.ResourceFields{Name: "NAS", Rules: "192.0.2.10 tcp 443\n192.0.2.11", Groups: []string{m.group.ID}})
	if err != nil {
		t.Fatal(err)
	}
	access := store.GroupAccess{Resources: []string{r.ID}}
	want := access
	want.Restricted = true
	if _, err := m.svc.UpdateGroup(ctx, m.group.ID, store.GroupFormFields(m.group, nil, &access), store.GroupFormFields(m.group, nil, &want)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b"} {
		if _, err := m.svc.CreateClient(ctx, core.ClientInput{Name: name, Enabled: true, Keepalive: -1, GroupID: m.group.ID, FilterEnabled: name == "b", FilterRules: []string{"192.0.2.0/24 tcp"}}, ""); err != nil {
			t.Fatal(err)
		}
	}
	m.srv.LongPoll = 10 * time.Millisecond
	hashes := map[string]bool{}
	for query, want := range map[string]string{
		"lists=1": "[[192.0.2.10/32 tcp 443 192.0.2.11/32] [192.0.2.0/24 tcp]] a [0] [] b [0 1] []",
		"":        "[] a [] [192.0.2.10/32 tcp 443 192.0.2.11/32] b [] [192.0.2.10/32 tcp 443 192.0.2.11/32 tcp]",
	} {
		get := func(have string) *http.Response {
			resp, err := client.Get("https://" + m.addr + pathConfig + "?" + query + "&have=" + have)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { resp.Body.Close() })
			return resp
		}
		var cr configResponse
		if err := json.NewDecoder(get("").Body).Decode(&cr); err != nil {
			t.Fatal(err)
		}
		names := map[string]string{}
		all, err := m.svc.Store.ListClients(ctx, store.ClientScope{All: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range all {
			names[c.ID] = c.Name
		}
		peers := map[string]string{}
		for _, p := range cr.Snapshot.Peers {
			if !p.Filter {
				t.Errorf("%q: %s is not restricted", query, names[p.ID])
			}
			peers[names[p.ID]] = fmt.Sprint(p.Within, " ", p.Allow)
		}
		if got := fmt.Sprint(cr.Snapshot.Lists, " a ", peers["a"], " b ", peers["b"]); got != want {
			t.Errorf("%q: %s, want %s", query, got, want)
		}
		if resp := get(cr.Hash); resp.StatusCode != http.StatusNoContent {
			t.Errorf("%q: the configuration it has is sent again: %d", query, resp.StatusCode)
		}
		hashes[cr.Hash] = true
	}
	if len(hashes) != 2 {
		t.Error("both forms have the same hash")
	}
	// The worker asks for the lists.
	w := newWorker(t, t.TempDir(), newBox(t), m.token(t, l))
	start(t, w)
	eventually(t, "the worker's configuration", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.st != nil && w.st.Snapshot != nil && len(w.st.Snapshot.Lists) == 2 && hashes[w.st.Hash]
	})
}

// A worker that does not say that it knows speed limits gets none, and one of
// this version does.
func TestLimitsForWorkers(t *testing.T) {
	ctx := context.Background()
	m := newMain(t)
	l := m.location(t, "fra")
	client := joinedClient(t, m, m.token(t, l))
	limit := store.OwnBandwidth{Set: true, Bandwidth: store.Bandwidth{Up: 1000}}
	c, err := m.svc.CreateClient(ctx, core.ClientInput{Name: "a", Enabled: true, Keepalive: -1, GroupID: m.group.ID, Bandwidth: limit}, "")
	if err != nil {
		t.Fatal(err)
	}
	m.srv.LongPoll = 10 * time.Millisecond
	for query, want := range map[string]int{"lists=1": 0, "lists=1&limits=1": 1} {
		get := func(have string) *http.Response {
			resp, err := client.Get("https://" + m.addr + pathConfig + "?" + query + "&have=" + have)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { resp.Body.Close() })
			return resp
		}
		var cr configResponse
		if err := json.NewDecoder(get("").Body).Decode(&cr); err != nil {
			t.Fatal(err)
		}
		if len(cr.Snapshot.Peers) != 1 || cr.Snapshot.Peers[0].ID != c.ID || len(cr.Snapshot.Peers[0].Limits) != want || len(cr.Snapshot.Limits) != want {
			t.Errorf("%s: %+v", query, cr.Snapshot)
		}
		if resp := get(cr.Hash); resp.StatusCode != http.StatusNoContent {
			t.Errorf("%s: the configuration it has is sent again: %d", query, resp.StatusCode)
		}
	}
	w := newWorker(t, t.TempDir(), newBox(t), m.token(t, l))
	start(t, w)
	eventually(t, "the worker's configuration", func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		return w.st != nil && w.st.Snapshot != nil && len(w.st.Snapshot.Limits) == 1 && w.st.Snapshot.Limits[0].Up == 1000
	})
}

// A worker whose host cannot limit speeds serves the clients, has the latest
// configuration, and says what is missing.
func TestWorkerWithoutSpeeds(t *testing.T) {
	ctx := context.Background()
	m := newMain(t)
	l := m.location(t, "fra")
	limit := store.OwnBandwidth{Set: true, Bandwidth: store.Bandwidth{Up: 1000}}
	c, err := m.svc.CreateClient(ctx, core.ClientInput{Name: "a", Enabled: true, Keepalive: -1, GroupID: m.group.ID, Bandwidth: limit}, "")
	if err != nil {
		t.Fatal(err)
	}
	mem := firewall.NewMemoryRunner()
	var works atomic.Bool
	w := newWorker(t, t.TempDir(), newBox(t), m.token(t, l))
	w.rulesCheck = 50 * time.Millisecond
	w.Applier = &core.Applier{Device: w.Device, Firewall: firewall.NewManager(func(ctx context.Context, stdin, name string, args ...string) (string, error) {
		if strings.Contains(stdin, "limit name") && !works.Load() {
			return "", errors.New("no such module")
		}
		return mem(ctx, stdin, name, args...)
	}, quiet)}
	start(t, w)
	eventually(t, "the report", func() bool {
		st, ok := m.svc.LocationStatusOf(l.ID)
		return ok && st.Applied != "" && st.Complete && st.Error == "" && strings.Contains(st.LimitsError, "no such module")
	})
	if got := peersOf(t, w.Device); !slices.Equal(got, keys(c)) {
		t.Errorf("serves %v", got)
	}
	works.Store(true)
	c2, err := m.svc.CreateClient(ctx, core.ClientInput{Name: "b", Enabled: true, Keepalive: -1, GroupID: m.group.ID}, "")
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "both clients", func() bool { return slices.Equal(peersOf(t, w.Device), keys(c, c2)) })
	eventually(t, "the speeds", func() bool { st, _ := m.svc.LocationStatusOf(l.ID); return st.LimitsError == "" && st.Error == "" })
}
