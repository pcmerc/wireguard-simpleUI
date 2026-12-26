package core

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"path/filepath"
	"reflect"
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

// forLimits reports whether a command is about the speed limits, which are
// apart from the rules that restrict clients.
func forLimits(stdin string, args []string) bool {
	s := stdin + strings.Join(args, " ")
	return strings.Contains(s, "wgsimpleui_limits") || strings.Contains(s, "WGSUILIMIT")
}

func (f *fakeIPTables) run(_ context.Context, stdin, name string, args ...string) (string, error) {
	if forLimits(stdin, args) {
		return "", errors.New("no speed limits")
	}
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
	a := &Applier{Device: dev, Log: log, Firewall: firewall.NewManager(func(_ context.Context, stdin, name string, args ...string) (string, error) {
		if name == "nft" && stdin != "" && !forLimits(stdin, args) {
			did = append(did, "rules")
		}
		return "", nil
	}, log)}
	own, _ := wg.GenerateKeyPair()
	kp, _ := wg.GenerateKeyPair()
	apply := func() error {
		p, err := PlanFromSnapshot(&Snapshot{Location: "main", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"},
			FirewallBackend: firewall.BackendNFTables, Peers: []SnapshotPeer{{ID: "bb", PublicKey: kp.Public, AllowedIPs: []string{"10.8.0.3/32"}}}}, "mock", time.Now(), log)
		if err != nil {
			t.Fatal(err)
		}
		return a.Apply(context.Background(), p, own.Private)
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
	if want := []string{"remove others", "remove others", "rules", "remove others", "rules"}; !slices.Equal(did, want) {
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
		if name == "nft" && stdin != "" && !forLimits(stdin, args) {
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

// The first synchronisation fails before there is a plan: looking for the
// rules finds nothing to do.
func TestRestoreRulesBeforeFirstPlan(t *testing.T) {
	ctx := context.Background()
	svc := syncService(t, &atomic.Bool{})
	svc.applier = Applier{} // as in a new process
	if err := svc.Store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := svc.Sync(ctx); err == nil {
		t.Fatal("synchronised without a database")
	}
	svc.restoreRules(ctx)
	if _, err := svc.Status(); err == nil {
		t.Error("the failure is forgotten")
	}
}

// A restricted client whose rules for IPv4 could be applied while those for
// IPv6 failed stays connected, and has these rules again when something else
// on the host removes them: not those of before, and not none.
func TestRestoreRulesWithoutIPv6(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)
	for _, before := range []bool{true, false} {
		dev, err := wg.NewDevice("mock", "wg0", filepath.Join(t.TempDir(), "run"), false, log)
		if err != nil {
			t.Fatal(err)
		}
		fw := &fakeIPTables{}
		a := &Applier{Device: dev, Firewall: firewall.NewManager(fw.run, log)}
		server, _ := wg.GenerateKeyPair()
		bob, _ := wg.GenerateKeyPair()
		six, _ := wg.GenerateKeyPair()
		apply := func(filter bool) error {
			s := &Snapshot{Location: "main", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24", "fd00::1/64"}, FirewallBackend: firewall.BackendIPTables,
				Peers: []SnapshotPeer{
					{ID: "bb", PublicKey: bob.Public, AllowedIPs: []string{"10.8.0.2/32"}, Filter: filter, Allow: []string{"192.168.1.10/32 tcp 443"}},
					{ID: "cc", PublicKey: six.Public, AllowedIPs: []string{"10.8.0.3/32", "fd00::3/128"}, Filter: true, Allow: []string{"192.168.1.10/32 tcp 443"}},
				}}
			p, err := PlanFromSnapshot(s, "mock", time.Now(), log)
			if err != nil {
				t.Fatal(err)
			}
			return a.Apply(ctx, p, server.Private)
		}
		connected := func(key string) bool {
			ps, err := dev.Peers(ctx)
			if err != nil {
				t.Fatal(err)
			}
			return slices.ContainsFunc(ps, func(p wg.PeerStat) bool { return p.PublicKey == key })
		}
		if before {
			if err := apply(false); err != nil {
				t.Fatal(err)
			}
		}
		fw.failV6.Store(true)
		if err := apply(true); !errors.Is(err, firewall.ErrIPv6) {
			t.Fatal(err)
		}
		want, _ := fw.rules()
		if !connected(bob.Public) || !strings.Contains(want, "wgsui-bb") {
			t.Fatalf("before %t: bob is not served with rules:\n%s", before, want)
		}
		if connected(six.Public) != before { // its rules are those of before
			t.Errorf("before %t: the client with IPv6: connected %t", before, connected(six.Public))
		}
		fw.v4, fw.v6 = "", "" // the host's firewall is loaded again
		if gone, err := a.RestoreRules(ctx); !gone || !errors.Is(err, firewall.ErrIPv6) {
			t.Errorf("before %t: gone %t, %v", before, gone, err)
		}
		if now, _ := fw.rules(); now != want {
			t.Errorf("before %t: other rules were put back:\n%s\nwant\n%s", before, now, want)
		}
		if !connected(bob.Public) || connected(six.Public) {
			t.Errorf("before %t: connected: bob %t, the one with IPv6 %t", before, connected(bob.Public), connected(six.Public))
		}
		// Once is enough: that IPv6 fails is known.
		if gone, err := a.RestoreRules(ctx); gone || err != nil {
			t.Errorf("before %t: again: gone %t, %v", before, gone, err)
		}
		fw.failV6.Store(false)
		if err := apply(true); err != nil || !connected(bob.Public) || !connected(six.Public) {
			t.Errorf("before %t: when it works again: %v", before, err)
		}
	}
}

// Each address is one client's in a plan, the one's to whom WireGuard gives
// what is sent to it.
func TestSeparate(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	plan := func(clients ...[]string) *Plan {
		t.Helper()
		s := &Snapshot{Location: "main", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/16"}, FirewallBackend: firewall.BackendNone}
		for i, nets := range clients {
			key := make([]byte, 32)
			key[0], key[1], key[2] = byte(i), byte(i>>8), 1
			s.Peers = append(s.Peers, SnapshotPeer{ID: fmt.Sprintf("%06x", i), PublicKey: base64.StdEncoding.EncodeToString(key), AllowedIPs: nets})
		}
		p, err := PlanFromSnapshot(s, "mock", time.Now(), log)
		if err != nil {
			t.Fatal(err)
		}
		for i, peer := range p.Device.Peers {
			if c := p.Spec.Clients[i]; c.ID != p.PeerIDs[i] || !slices.Equal(c.Sources, peer.AllowedIPs) {
				t.Fatalf("client %d: %+v, peer %s %+v", i, c, p.PeerIDs[i], peer)
			}
		}
		return p
	}
	for name, tc := range map[string]struct{ in, want [][]string }{
		"nothing in common": {[][]string{{"10.8.0.2/32", "192.168.1.1/24"}, {"10.8.0.3/32"}}, [][]string{{"10.8.0.2/32", "192.168.1.1/24"}, {"10.8.0.3/32"}}},
		"an address": {[][]string{{"10.8.0.2/32", "10.8.0.8/29"}, {"10.8.0.9/32"}, {"10.8.0.15/32"}},
			[][]string{{"10.8.0.2/32", "10.8.0.8/32", "10.8.0.10/31", "10.8.0.12/31", "10.8.0.14/32"}, {"10.8.0.9/32"}, {"10.8.0.15/32"}}},
		"one in one in another": {[][]string{{"10.8.4.0/22"}, {"10.8.4.0/23"}, {"10.8.4.0/32"}},
			[][]string{{"10.8.6.0/23"}, {"10.8.4.1/32", "10.8.4.2/31", "10.8.4.4/30", "10.8.4.8/29", "10.8.4.16/28", "10.8.4.32/27", "10.8.4.64/26", "10.8.4.128/25", "10.8.5.0/24"}, {"10.8.4.0/32"}}},
		"its own address":      {[][]string{{"10.8.0.2/32", "10.8.0.0/30"}, {"10.8.0.1/32"}}, [][]string{{"10.8.0.2/32", "10.8.0.0/32", "10.8.0.2/31"}, {"10.8.0.1/32"}}},
		"the same twice":       {[][]string{{"10.8.0.2/32"}, {"10.8.0.2/32", "10.8.0.3/32"}, {"10.8.0.2/32"}}, [][]string{{"10.8.0.2/32"}, {"10.8.0.3/32"}}},
		"IPv6":                 {[][]string{{"fd00::/126"}, {"fd00::3/128", "10.8.0.0/16"}}, [][]string{{"fd00::/127", "fd00::2/128"}, {"fd00::3/128", "10.8.0.0/16"}}},
		"all of the addresses": {[][]string{{"0.0.0.0/0"}, {"0.0.0.0/1"}, {"128.0.0.0/1"}}, [][]string{{"0.0.0.0/1"}, {"128.0.0.0/1"}}},
	} {
		var got [][]string
		for _, p := range plan(tc.in...).Device.Peers {
			got = append(got, wg.Strings(p.AllowedIPs))
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}

	r := rand.New(rand.NewPCG(1, 2))
	for range 300 {
		var in [][]string
		for range 1 + r.IntN(6) {
			var nets []string
			for range 1 + r.IntN(3) {
				nets = append(nets, fmt.Sprintf("10.8.0.%d/%d", r.IntN(64), 26+r.IntN(7)))
			}
			in = append(in, nets)
		}
		p := plan(in...)
		for n := range 64 {
			x := netip.AddrFrom4([4]byte{10, 8, 0, byte(n)})
			owner, bits := "", -1
			for i, nets := range in {
				for _, s := range nets {
					if n := netip.MustParsePrefix(s); n.Contains(x) && n.Bits() > bits {
						owner, bits = fmt.Sprintf("%06x", i), n.Bits()
					}
				}
			}
			var have []string
			for i, peer := range p.Device.Peers {
				if slices.ContainsFunc(peer.AllowedIPs, func(n netip.Prefix) bool { return n.Contains(x) }) {
					have = append(have, p.PeerIDs[i])
				}
			}
			if owner == "" && len(have) > 0 || owner != "" && !slices.Equal(have, []string{owner}) {
				t.Fatalf("%q: %s is of %q, want %q", in, x, have, owner)
			}
		}
	}

	// Too many pieces: the network is left out.
	many := [][]string{{"10.8.0.2/32", "10.9.0.0/16"}}
	for i := range 2 * maxPieces {
		many = append(many, []string{fmt.Sprintf("10.9.%d.%d/32", i>>6, i&63<<2)})
	}
	if got := wg.Strings(plan(many...).Device.Peers[0].AllowedIPs); !slices.Equal(got, []string{"10.8.0.2/32"}) {
		t.Errorf("%d networks", len(got))
	}
}

// A client with a network that has the address of another one could use what
// that one was allowed once it is gone, as long as its rules are in force.
func TestBorrowedRules(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)
	dev, err := wg.NewDevice("mock", "wg0", filepath.Join(t.TempDir(), "run"), false, log)
	if err != nil {
		t.Fatal(err)
	}
	fw := &fakeIPTables{}
	a := &Applier{Device: dev, Firewall: firewall.NewManager(fw.run, log)}
	server, _ := wg.GenerateKeyPair()
	var keys []string
	for range 4 {
		kp, _ := wg.GenerateKeyPair()
		keys = append(keys, kp.Public)
	}
	plan := func(n int, bb ...string) *Plan {
		s := &Snapshot{Location: "main", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"}, FirewallBackend: firewall.BackendIPTables,
			Peers: []SnapshotPeer{
				{ID: "aa", PublicKey: keys[0], AllowedIPs: []string{"10.8.0.2/32", "10.8.0.4/30"}, Filter: true, Allow: []string{"192.168.1.10/32 tcp 443"}},
				{ID: "cc", PublicKey: keys[1], AllowedIPs: []string{"10.8.0.3/32"}, Filter: true, Allow: []string{"192.168.1.10/32 tcp 443"}},
				{ID: "dd", PublicKey: keys[2], AllowedIPs: []string{"10.8.0.9/32", "10.8.0.4/29"}},
				{ID: "bb", PublicKey: keys[3], AllowedIPs: []string{"10.8.0.5/32"}, Filter: len(bb) > 0, Allow: bb},
			}[:n]}
		p, err := PlanFromSnapshot(s, "mock", time.Now(), log)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	check := func(when string, want ...bool) {
		t.Helper()
		ps, err := dev.Peers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got := make([]bool, len(keys))
		for i, k := range keys {
			got[i] = slices.ContainsFunc(ps, func(p wg.PeerStat) bool { return p.PublicKey == k })
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", when, got, want)
		}
	}
	all := func() {
		t.Helper()
		fw.failV4.Store(false)
		if err := a.Apply(ctx, plan(4), server.Private); err != nil {
			t.Fatal(err)
		}
		check("all", true, true, true, true)
	}
	all()
	if err := a.KeepPeers(ctx, plan(3).Device.Peers); err != nil {
		t.Fatal(err)
	}
	check("the time of one ended", false, true, true, false)
	fw.failV4.Store(true)
	if err := a.Apply(ctx, plan(3), server.Private); err == nil {
		t.Fatal("applied")
	}
	check("and the rules cannot be changed", false, true, true, false)
	fw.failV4.Store(false)
	if err := a.Apply(ctx, plan(3), server.Private); err != nil {
		t.Fatal(err)
	}
	check("with new rules", true, true, true, false)
	all()
	fw.failV4.Store(true)
	if err := a.Apply(ctx, plan(4, "192.168.1.11/32"), server.Private); err == nil {
		t.Fatal("applied")
	}
	check("one is restricted, and its rules cannot be changed", true, true, true, false)
	all()
	// Nobody goes.
	if err := a.KeepPeers(ctx, plan(4).Device.Peers); err != nil {
		t.Fatal(err)
	}
	check("nobody goes", true, true, true, true)
}

// Something removes the rules of one address family, and the next change
// cannot load any: the clients that need rules are disconnected.
func TestRulesOfOneFamilyGone(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)
	for _, gone := range []string{"v4", "v6", "both", "none"} {
		for _, fail := range []string{"v4", "v6", "both"} {
			t.Run(gone+" gone, "+fail+" fails", func(t *testing.T) {
				dev, err := wg.NewDevice("mock", "wg0", filepath.Join(t.TempDir(), "run"), false, log)
				if err != nil {
					t.Fatal(err)
				}
				fw := &fakeIPTables{}
				a := &Applier{Device: dev, Firewall: firewall.NewManager(fw.run, log)}
				x, _ := wg.GenerateKeyPair()
				u, _ := wg.GenerateKeyPair()
				n, _ := wg.GenerateKeyPair()
				kp, _ := wg.GenerateKeyPair()
				apply := func(more bool) error {
					s := &Snapshot{Location: "main", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24", "fd00::1/64"},
						FirewallBackend: firewall.BackendIPTables,
						Peers: []SnapshotPeer{{ID: "bb", PublicKey: u.Public, AllowedIPs: []string{"10.8.0.3/32", "fd00::3/128"}},
							{ID: "aa", PublicKey: x.Public, AllowedIPs: []string{"10.8.0.2/32", "fd00::2/128"}, Filter: true, Allow: []string{"192.0.2.10/32 tcp 443"}}}}
					if more {
						s.Peers = append(s.Peers, SnapshotPeer{ID: "cc", PublicKey: n.Public, AllowedIPs: []string{"10.8.0.4/32"}, Filter: true, Allow: []string{"192.0.2.10/32 tcp 443"}})
					}
					p, err := PlanFromSnapshot(s, "mock", time.Now(), log)
					if err != nil {
						t.Fatal(err)
					}
					return a.Apply(ctx, p, kp.Private)
				}
				has := func(k string) bool {
					ps, _ := dev.Peers(ctx)
					return slices.ContainsFunc(ps, func(p wg.PeerStat) bool { return p.PublicKey == k })
				}
				if err := apply(false); err != nil || !has(x.Public) {
					t.Fatal(err)
				}
				fw.mu.Lock()
				if gone == "v4" || gone == "both" {
					fw.v4 = ""
				}
				if gone == "v6" || gone == "both" {
					fw.v6 = ""
				}
				fw.mu.Unlock()
				fw.failV4.Store(fail != "v6")
				fw.failV6.Store(fail != "v4")
				err = apply(true)
				v4, v6 := fw.rules()
				if err == nil {
					t.Error("no error")
				}
				if has(x.Public) && (v4 == "" || v6 == "") {
					t.Error("connected without its rules")
				}
				if has(n.Public) != (fail == "v6") { // it has IPv4 only, and those were loaded
					t.Error("a new client is connected")
				}
			})
		}
	}
}
