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

func (f *fakeIPTables) run(_ context.Context, stdin, name string, _ ...string) (string, error) {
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
	svc.Firewall = firewall.NewManager(func(_ context.Context, stdin, name string, _ ...string) (string, error) {
		if name == "nft" && stdin != "" {
			there, loads = true, loads+1
		}
		if !there {
			return "", errors.New("no such table")
		}
		return "", nil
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
			svc.Firewall = firewall.NewManager(func(_ context.Context, _, name string, _ ...string) (string, error) {
				if gone {
					return "", errors.New(name + " failed")
				}
				return "", nil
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
