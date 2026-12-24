package wg

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"testing"
	"time"
)

// flow is an interface whose peers move what the test says.
type flow struct {
	Device
	moved map[string]int64
	fail  error
	// refuse is the error of a change that changes nothing.
	refuse error
	// during runs while the peers are changed, and read once after they were
	// read.
	during, read func()
}

func (f *flow) Peers(ctx context.Context) ([]PeerStat, error) {
	list, err := f.Device.Peers(ctx)
	for i := range list {
		list[i].RxBytes, list[i].TxBytes = f.moved[list[i].PublicKey], 0
	}
	if read := f.read; read != nil {
		f.read = nil
		read()
	}
	return list, err
}

func (f *flow) Sync(ctx context.Context, cfg DeviceConfig) error {
	if f.refuse != nil {
		return f.refuse
	}
	if f.during != nil {
		f.during()
	}
	before, err := f.Device.Peers(ctx)
	if err != nil {
		return err
	}
	if err := f.Device.Sync(ctx, cfg); err != nil {
		return err
	}
	left := map[string]bool{}
	for _, p := range cfg.Peers {
		left[p.PublicKey] = true
	}
	for _, p := range before {
		if !left[p.PublicKey] {
			delete(f.moved, p.PublicKey)
		}
	}
	return f.fail
}

// What a peer moved is in the statistics once: as those of the peer, or after
// it was removed as its last ones.
func TestCounted(t *testing.T) {
	ctx := context.Background()
	mock, err := newDevice("mock", "wg0", t.TempDir(), false, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	server, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	f := &flow{Device: mock, moved: map[string]int64{}}
	d := Counted(f)
	a, b, c := testPublicKey(t), testPublicKey(t), testPublicKey(t)
	serve := func(keys ...string) error {
		cfg := DeviceConfig{PrivateKey: server.Private, ListenPort: 51820}
		for i, k := range keys {
			cfg.Peers = append(cfg.Peers, ServerPeer{PublicKey: k, AllowedIPs: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 8, 0, byte(i + 2)}), 32)}})
		}
		return d.Sync(ctx, cfg)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(what string, peers, removed map[string]int64) {
		t.Helper()
		ps, rs, err := Stats(ctx, d)
		must(err)
		for _, x := range []struct {
			name string
			got  []PeerStat
			want map[string]int64
		}{{"peers", ps, peers}, {"removed", rs, removed}} {
			got := map[string]int64{}
			for _, p := range x.got {
				got[p.PublicKey] += p.RxBytes
				if p.Added.IsZero() || time.Since(p.Added) > time.Minute {
					t.Errorf("%s: added at %v", what, p.Added)
				}
			}
			if len(got) != len(x.want) || len(got) != len(x.got) {
				t.Fatalf("%s: %s %v, want %v", what, x.name, got, x.want)
			}
			for k, n := range x.want {
				if got[k] != n {
					t.Fatalf("%s: %s %v, want %v", what, x.name, got, x.want)
				}
			}
		}
	}
	must(d.Up(ctx, nil, 1420))
	must(serve(a, b))
	f.moved[a], f.moved[b] = 100, 200
	check("both there", map[string]int64{a: 100, b: 200}, nil)

	// Another key: what the old one moved since is not lost, and comes once.
	f.moved[a] = 150
	must(serve(b, c))
	f.moved[c] = 7
	check("another key", map[string]int64{b: 200, c: 7}, map[string]int64{a: 150})
	check("again", map[string]int64{b: 200, c: 7}, nil)

	// Removed by a change that failed in the end.
	f.fail = errors.New("the address could not be set")
	if err := serve(b); err == nil {
		t.Fatal("the change did not fail")
	}
	f.fail = nil
	check("a change that failed", map[string]int64{b: 200}, map[string]int64{c: 7})
	f.refuse = errors.New("the tool is missing")
	if err := serve(); err == nil {
		t.Fatal("the change did not fail")
	}
	f.refuse = nil
	check("a change that did nothing", map[string]int64{b: 200}, nil)
	// One that ends while the statistics are read.
	must(serve(b, a))
	f.moved[a] = 9
	f.read = func() { must(serve(b)) }
	check("changed while they were read", map[string]int64{b: 200}, map[string]int64{a: 9})

	// Statistics read while the peers are changed are of before or after.
	f.moved[b] = 300
	done := make(chan struct{})
	f.during = func() {
		go func() {
			defer close(done)
			check("during a change", map[string]int64{}, map[string]int64{b: 300})
		}()
		time.Sleep(100 * time.Millisecond)
	}
	must(serve())
	<-done
	f.during = nil

	must(serve(a, b))
	f.moved[a], f.moved[b] = 5, 6
	must(d.RemovePeers(ctx, []string{a}))
	must(d.ClearPeers(ctx))
	check("removed and cleared", nil, map[string]int64{a: 5, b: 6})
	must(serve(a))
	f.moved[a] = 8
	must(d.Down(ctx))
	check("down", nil, map[string]int64{a: 8})
}
