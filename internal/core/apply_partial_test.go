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
