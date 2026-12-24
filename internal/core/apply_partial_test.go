package core

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// fakeIPTables records what iptables-restore last committed per family,
// and fails a family on demand.
type fakeIPTables struct {
	mu             sync.Mutex
	v4, v6         string
	failV4, failV6 atomic.Bool
}

func (f *fakeIPTables) run(_ context.Context, stdin, name string, args ...string) (string, error) {
	switch name {
	case "iptables-restore":
		if f.failV4.Load() {
			return "", errors.New("iptables-restore: failed")
		}
		f.mu.Lock()
		f.v4 = stdin
		f.mu.Unlock()
	case "ip6tables-restore":
		if f.failV6.Load() {
			return "", errors.New("ip6tables-restore: failed")
		}
		f.mu.Lock()
		f.v6 = stdin
		f.mu.Unlock()
	default:
		if v4, v6 := f.rules(); slices.Contains(args, "-S") || strings.HasSuffix(name, "-save") {
			return map[string]string{"iptables": v4, "ip6tables": v6}[strings.TrimSuffix(name, "-save")], nil
		}
	}
	return "", nil
}

func (f *fakeIPTables) rules() (string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.v4, f.v6
}

// A firewall apply that fails for one address family after the other took
// the new rules leaves the rules in force unknown: a filtered client whose
// rules were active before is not taken back while the firewall still
// fails, as one family may have no rule for it.
func TestPartialFirewallFailureForgetsActiveRules(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)
	dev, err := wg.NewDevice("mock", "wg0", filepath.Join(t.TempDir(), "run"), false, log)
	if err != nil {
		t.Fatal(err)
	}
	fw := &fakeIPTables{}
	a := &Applier{Device: dev, Firewall: firewall.NewManager(fw.run, log)}
	x, _ := wg.GenerateKeyPair()
	u, _ := wg.GenerateKeyPair()
	snap := func(withX bool) *Snapshot {
		s := &Snapshot{Location: "main", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24", "fd00::1/64"},
			FirewallBackend: firewall.BackendIPTables,
			Peers:           []SnapshotPeer{{ID: "bb", PublicKey: u.Public, AllowedIPs: []string{"10.8.0.3/32", "fd00::3/128"}}}}
		if withX {
			s.Peers = append(s.Peers, SnapshotPeer{ID: "aa", PublicKey: x.Public, AllowedIPs: []string{"10.8.0.2/32", "fd00::2/128"},
				Filter: true, Allow: []string{"192.0.2.10/32 tcp 443"}})
		}
		return s
	}
	apply := func(s *Snapshot) error {
		p, err := PlanFromSnapshot(s, "mock", time.Now(), log)
		if err != nil {
			t.Fatal(err)
		}
		kp, _ := wg.GenerateKeyPair()
		return a.Apply(ctx, p, kp.Private)
	}
	has := func(k string) bool {
		ps, _ := dev.Peers(ctx)
		return slices.ContainsFunc(ps, func(p wg.PeerStat) bool { return p.PublicKey == k })
	}

	// 1. x (filtered) is served with its rules.
	if err := apply(snap(true)); err != nil {
		t.Fatal(err)
	}
	// 2. x is disabled; ip6tables-restore fails, iptables-restore committed.
	fw.failV6.Store(true)
	if err := apply(snap(false)); err == nil {
		t.Fatal("expected a firewall error")
	}
	if has(x.Public) {
		t.Fatal("x still connected after it was disabled")
	}
	// 3. x is enabled again with the same rules; this time IPv4 fails.
	fw.failV6.Store(false)
	fw.failV4.Store(true)
	err = apply(snap(true))
	v4, _ := fw.rules()
	if err == nil {
		t.Fatal("expected a firewall error")
	}
	if has(x.Public) {
		t.Fatalf("filtered client connected while the IPv4 rules have no rule for it:\n%s", v4)
	}
	// Once the firewall works again, it is served with its rules.
	fw.failV4.Store(false)
	if err := apply(snap(true)); err != nil || !has(x.Public) {
		t.Fatalf("after the firewall recovered: %v, connected %t", err, has(x.Public))
	}
	if v4, v6 := fw.rules(); !strings.Contains(v4, "wgsui-aa") || !strings.Contains(v6, "wgsui-aa") {
		t.Fatalf("rules:\n%s\n%s", v4, v6)
	}
}

// renamedDev is a device whose interface had another name in an earlier run.
type renamedDev struct {
	wg.Device
	others []string // interfaces with the private key; what was done, in order
	fail   bool
	log    *[]string
}

func (d *renamedDev) RemoveOthers(context.Context, string) ([]string, error) {
	*d.log = append(*d.log, "remove others")
	if d.fail {
		return nil, errors.New("wg show: failed")
	}
	others := d.others
	d.others = nil
	return others, nil
}

// After the interface got another name, the one that the last run left up
// goes before the rules that restrict its clients do.
func TestRenamedInterface(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	mock, err := wg.NewDevice("mock", "wg1", filepath.Join(t.TempDir(), "run"), false, log)
	if err != nil {
		t.Fatal(err)
	}
	var did []string
	dev := &renamedDev{Device: mock, others: []string{"wg0"}, fail: true, log: &did}
	a := &Applier{Device: dev, Log: log, Firewall: firewall.NewManager(func(_ context.Context, stdin, name string, _ ...string) (string, error) {
		if name == "nft" && stdin != "" {
			did = append(did, "rules")
		}
		return "", nil
	}, log)}
	kp, _ := wg.GenerateKeyPair()
	apply := func() error {
		p, err := PlanFromSnapshot(&Snapshot{Location: "main", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"},
			FirewallBackend: firewall.BackendNFTables, Peers: []SnapshotPeer{{ID: "bb", PublicKey: kp.Public, AllowedIPs: []string{"10.8.0.3/32"}}}}, "mock", time.Now(), log)
		if err != nil {
			t.Fatal(err)
		}
		return a.Apply(context.Background(), p, kp.Private)
	}
	peers := func() int { ps, _ := dev.Peers(context.Background()); return len(ps) }
	if err := apply(); err == nil || peers() != 0 {
		t.Fatalf("clients are served (%d) although the old interface may still be up (%v)", peers(), err)
	}
	dev.fail = false
	for range 2 {
		if err := apply(); err != nil || peers() != 1 {
			t.Fatalf("%d peers, %v", peers(), err)
		}
	}
	if want := []string{"remove others", "remove others", "rules", "rules"}; !slices.Equal(did, want) {
		t.Errorf("did %v, want %v", did, want)
	}
}

// When something else removes the rules, they come back.
func TestRestoreRules(t *testing.T) {
	ctx := context.Background()
	svc := syncService(t, &atomic.Bool{})
	there, loads := false, 0
	mem := firewall.NewMemoryRunner()
	svc.Firewall = firewall.NewManager(func(ctx context.Context, stdin, name string, args ...string) (string, error) {
		if name == "nft" && stdin != "" {
			there, loads = true, loads+1
		}
		if !there {
			return "", errors.New("no such table")
		}
		return mem(ctx, stdin, name, args...)
	}, svc.Log)
	if err := svc.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	svc.restoreRules(ctx)
	if loads != 1 {
		t.Fatalf("loaded %d times although they are there", loads)
	}
	there = false // nft flush ruleset
	svc.restoreRules(ctx)
	if loads != 2 || !there {
		t.Fatalf("loaded %d times after they were removed", loads)
	}
	// Also while the database does not answer.
	if err := svc.Store.Close(); err != nil {
		t.Fatal(err)
	}
	there = false
	svc.syncMu.Lock() // held while it is waited for
	svc.restoreRules(ctx)
	svc.syncMu.Unlock()
	if loads != 3 || !there {
		t.Fatalf("loaded %d times without the database", loads)
	}
}

// When the rules are gone and cannot be applied, the clients that they
// restrict are disconnected, whoever notices first.
func TestRulesGoneFailsClosed(t *testing.T) {
	ctx := context.Background()
	for name, notice := range map[string]func(*Service){
		"check":                      func(svc *Service) { svc.restoreRules(ctx); svc.retrySync(ctx) },
		"sync":                       func(svc *Service) { _ = svc.Sync(ctx) },
		"check without the database": func(svc *Service) { _ = svc.Store.Close(); svc.restoreRules(ctx) },
	} {
		t.Run(name, func(t *testing.T) {
			svc := syncService(t, &atomic.Bool{})
			gone := false
			mem := firewall.NewMemoryRunner()
			svc.Firewall = firewall.NewManager(func(ctx context.Context, stdin, name string, args ...string) (string, error) {
				if gone {
					return "", errors.New(name + " failed")
				}
				return mem(ctx, stdin, name, args...)
			}, svc.Log)
			open := mkClient(t, svc, "open", "")
			filtered, err := svc.CreateClient(ctx, ClientInput{Name: "filtered", Enabled: true, Keepalive: -1, FilterEnabled: true, FilterRules: []string{"192.168.1.10 tcp 443"}}, "")
			if err != nil {
				t.Fatal(err)
			}
			if got := livePeers(t, svc, open, filtered); !slices.Equal(got, []bool{true, true}) {
				t.Fatalf("before: %v", got)
			}
			gone = true
			notice(svc)
			// Without the database it is not known who is not restricted.
			if got := livePeers(t, svc, open, filtered); !slices.Equal(got, []bool{!strings.Contains(name, "without"), false}) {
				t.Errorf("after: %v", got)
			}
			if name == "check without the database" {
				return
			}
			if _, err := svc.Status(); err == nil {
				t.Error("not reported")
			}
			gone = false
			svc.retrySync(ctx)
			if got := livePeers(t, svc, open, filtered); !slices.Equal(got, []bool{true, true}) {
				t.Errorf("when it works again: %v", got)
			}
			if _, err := svc.Status(); err != nil {
				t.Error(err)
			}
		})
	}
}

// A host that cannot filter IPv6 does not serve the clients with IPv6
// networks. Those of others are changed and added as before.
func TestIPv6NetworkWithoutIPv6(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)
	dev, err := wg.NewDevice("mock", "wg0", filepath.Join(t.TempDir(), "run"), false, log)
	if err != nil {
		t.Fatal(err)
	}
	fw := &fakeIPTables{}
	fw.failV6.Store(true)
	a := &Applier{Device: dev, Firewall: firewall.NewManager(fw.run, log)}
	server, _ := wg.GenerateKeyPair()
	keys := map[string]string{}
	peer := func(id, port string, allowed ...string) SnapshotPeer {
		if keys[id] == "" {
			kp, _ := wg.GenerateKeyPair()
			keys[id] = kp.Public
		}
		return SnapshotPeer{ID: id, PublicKey: keys[id], AllowedIPs: allowed, Filter: port != "", Allow: []string{"192.0.2.10/32 tcp " + port}}
	}
	apply := func(peers ...SnapshotPeer) error {
		s := &Snapshot{Location: "main", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"},
			FirewallBackend: firewall.BackendIPTables, Peers: peers}
		p, err := PlanFromSnapshot(s, "mock", time.Now(), log)
		if err != nil {
			t.Fatal(err)
		}
		return a.Apply(ctx, p, server.Private)
	}
	connected := func() string {
		ps, _ := dev.Peers(ctx)
		var ids []string
		for id, key := range keys {
			if slices.ContainsFunc(ps, func(p wg.PeerStat) bool { return p.PublicKey == key }) {
				ids = append(ids, id)
			}
		}
		slices.Sort(ids)
		return strings.Join(ids, " ")
	}
	if err := apply(peer("aa", "443", "10.8.0.2/32"), peer("bb", "", "10.8.0.3/32")); err != nil || connected() != "aa bb" {
		t.Fatalf("without IPv6 networks: %v, connected %q", err, connected())
	}
	// One that is not restricted needs no rules for it.
	if err := apply(peer("aa", "443", "10.8.0.2/32"), peer("bb", "", "10.8.0.3/32", "fd99::/64")); err != nil || connected() != "aa bb" {
		t.Fatalf("not restricted: %v, connected %q", err, connected())
	}
	// Now it is. aa's rules change, and cc is new.
	for range 2 {
		err := apply(peer("aa", "80", "10.8.0.2/32"), peer("bb", "443", "10.8.0.3/32", "fd99::/64"), peer("cc", "22", "10.8.0.4/32"))
		if !errors.Is(err, firewall.ErrIPv6) || connected() != "aa cc" {
			t.Fatalf("with one: %v, connected %q", err, connected())
		}
		if v4, _ := fw.rules(); !strings.Contains(v4, "--dport 80 ") || !strings.Contains(v4, "--dport 22 ") || strings.Contains(v4, "--dport 443") {
			t.Fatalf("rules:\n%s", v4)
		}
	}
	// If the rules for IPv4 fail as well, only what they had before stays.
	fw.failV4.Store(true)
	if err := apply(peer("aa", "80", "10.8.0.2/32"), peer("bb", "443", "10.8.0.3/32", "fd99::/64"), peer("cc", "23", "10.8.0.4/32")); err == nil || connected() != "aa" {
		t.Fatalf("with a firewall that fails: %v, connected %q", err, connected())
	}
	fw.failV4.Store(false)
	if err := apply(peer("aa", "80", "10.8.0.2/32"), peer("bb", "", "10.8.0.3/32"), peer("cc", "23", "10.8.0.4/32")); err != nil || connected() != "aa bb cc" {
		t.Fatalf("without the network: %v, connected %q", err, connected())
	}

	// A failure while the rules for IPv6 are there takes nobody away whose
	// rules hold: bb's are the same, and aa's for IPv4 are the new ones.
	fw.failV6.Store(false)
	bb := peer("bb", "443", "10.8.0.3/32", "fd99::/64")
	if err := apply(peer("aa", "80", "10.8.0.2/32"), bb); err != nil || connected() != "aa bb" {
		t.Fatalf("with IPv6: %v, connected %q", err, connected())
	}
	fw.failV6.Store(true)
	for _, port := range []string{"81", "82"} {
		if err := apply(peer("aa", port, "10.8.0.2/32"), bb, peer("cc", "443", "10.8.0.4/32", "fd98::/64")); !errors.Is(err, firewall.ErrIPv6) || connected() != "aa bb" {
			t.Fatalf("a failure: %v, connected %q", err, connected())
		}
	}
	// It is told also when nobody needs rules for IPv6 any more: those of
	// before are still there.
	if err := apply(peer("aa", "82", "10.8.0.2/32"), peer("bb", "", "10.8.0.3/32", "fd99::/64")); !errors.Is(err, firewall.ErrIPv6) || connected() != "aa bb" {
		t.Fatalf("rules that stay: %v, connected %q", err, connected())
	}
	fw.failV6.Store(false)
	if err := apply(peer("aa", "82", "10.8.0.2/32"), peer("bb", "", "10.8.0.3/32", "fd99::/64")); err != nil || connected() != "aa bb" {
		t.Fatalf("when it works again: %v, connected %q", err, connected())
	}
}

// Rules that the host saved before access was taken away, and loads again,
// are replaced, also while the database does not answer.
func TestSavedRulesLoadedAgain(t *testing.T) {
	ctx := context.Background()
	for backend, tool := range map[string]string{firewall.BackendNFTables: "nft", firewall.BackendIPTables: "iptables-restore"} {
		svc := mainService(t)
		run := firewall.NewMemoryRunner()
		svc.Firewall = firewall.NewManager(run, svc.Log)
		s, err := svc.Settings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		s.FirewallBackend = backend
		if err := svc.SaveSettingsRaw(ctx, s); err != nil {
			t.Fatal(err)
		}
		c, err := svc.CreateClient(ctx, ClientInput{Name: "bob", Enabled: true, Keepalive: -1, FilterEnabled: true, FilterRules: []string{"192.0.2.0/24"}}, "")
		if err != nil {
			t.Fatal(err)
		}
		rules := func() string {
			out, _ := run(ctx, "", strings.TrimSuffix(tool, "-restore"), "list", "-S")
			return out
		}
		saved := rules()
		in := InputFromClient(c)
		in.FilterRules = []string{"192.0.2.10/32 tcp 443"}
		in.Version = formInput(t, svc, c).Version
		if err := svc.UpdateClient(ctx, c, in); err != nil {
			t.Fatal(err)
		}
		_, _ = run(ctx, saved, tool)
		if !strings.Contains(rules(), "192.0.2.0/24") {
			t.Fatalf("%s: not loaded:\n%s", backend, rules())
		}
		_ = svc.Store.Close()
		svc.restoreRules(ctx)
		if strings.Contains(rules(), "192.0.2.0/24") || !strings.Contains(rules(), "192.0.2.10") {
			t.Errorf("%s: the old access stays:\n%s", backend, rules())
		}
	}
}
