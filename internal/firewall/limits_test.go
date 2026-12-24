package firewall

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func speeds(up, down int) *Limits {
	p := netip.MustParsePrefix
	return &Limits{Interface: "wg0", List: []Limit{
		{ID: "a1", Up: up, Down: down, Members: []netip.Prefix{p("10.8.0.2/32"), p("fd00::2/128")}},
		{ID: "a2", Down: 20000, Members: []netip.Prefix{p("10.8.0.3/32")}},
		{ID: "a1", Shared: true, Up: 5000, Members: []netip.Prefix{p("10.8.0.2/32"), p("10.8.0.3/32")}},
	}}
}

func TestLimitsValidate(t *testing.T) {
	if err := speeds(64, MaxRate).Validate(); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Limits){
		"interface": func(l *Limits) { l.Interface = "wg0; flush ruleset" },
		"id":        func(l *Limits) { l.List[1].ID = `x" drop` },
		"no id":     func(l *Limits) { l.List[1].ID = "" },
		"slow":      func(l *Limits) { l.List[0].Up = MinRate - 1 },
		"fast":      func(l *Limits) { l.List[0].Down = MaxRate + 1 },
		"negative":  func(l *Limits) { l.List[0].Up = -1 },
	} {
		l := speeds(64, 64)
		change(l)
		if l.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRenderNFTLimits(t *testing.T) {
	s, mark := RenderNFTLimits(speeds(1000, 80000))
	mustContain(t, s,
		"table inet wgsimpleui_limits\ndelete table inet wgsimpleui_limits\ntable inet wgsimpleui_limits {",
		"limit up_ca1 { rate over 125000 bytes/second burst 196608 bytes; }",
		"limit down_ca1 { rate over 10000000 bytes/second burst 2500000 bytes; }",
		`iifname "wg0" limit name ip saddr map { 10.8.0.2/32 : "up_ca1" } drop`,
		`oifname "wg0" limit name ip daddr map { 10.8.0.2/32 : "down_ca1", 10.8.0.3/32 : "down_ca2" } drop`,
		`iifname "wg0" limit name ip6 saddr map { fd00::2/128 : "up_ca1" } drop`,
		`iifname "wg0" limit name ip saddr map { 10.8.0.2/32 : "up_ua1", 10.8.0.3/32 : "up_ua1" } drop`,
		"hook forward priority filter - 6", mark)
	mustNotContain(t, s, "up_ca2", "down_ua1")
	if _, other := RenderNFTLimits(speeds(1001, 80000)); other == mark {
		t.Error("another speed has the same mark")
	}
	if s, _ := RenderNFTLimits(&Limits{Interface: "wg0"}); s != "table inet wgsimpleui_limits\ndelete table inet wgsimpleui_limits\n" {
		t.Errorf("none: %s", s)
	}
}

func TestRenderIPTLimits(t *testing.T) {
	s, mark := RenderIPTLimits(speeds(1000, 80000), false, []string{"FORWARD"})
	mustContain(t, s, "*mangle\n:WGSUILIMIT - [0:0]\n",
		"-A WGSUILIMIT -i wg0 -s 10.8.0.2/32 -m hashlimit --hashlimit-above 125000b/s --hashlimit-burst 196608b --hashlimit-name wgsui-up-ca1-1000 --hashlimit-htable-size 1 -j DROP",
		"-A WGSUILIMIT -o wg0 -d 10.8.0.3/32 -m hashlimit --hashlimit-above 2500000b/s --hashlimit-burst 2578189b --hashlimit-name wgsui-down-ca2-20000 --hashlimit-htable-size 1 -j DROP",
		"-s 10.8.0.3/32 -m hashlimit --hashlimit-above 625000b/s --hashlimit-burst 644595b --hashlimit-name wgsui-up-ua1-5000",
		"wgsui-mark-"+mark, "-I FORWARD 1 -j WGSUILIMIT\nCOMMIT\n")
	mustNotContain(t, s, "fd00::")
	s, _ = RenderIPTLimits(speeds(1000, 80000), true, nil)
	mustContain(t, s, "-s fd00::2/128")
	mustNotContain(t, s, "10.8.0.")
}

// The limits are changed only when they have to be, those of another backend
// go, and they come back when something else removes them.
func TestManagerLimits(t *testing.T) {
	ctx := context.Background()
	for _, backend := range []string{BackendNFTables, BackendIPTables} {
		mem, loads, lost := NewMemoryRunner(), []string{}, false
		run := func(ctx context.Context, stdin, name string, args ...string) (string, error) {
			if s := stdin + strings.Join(args, " "); strings.Contains(s, nftLimits) || strings.Contains(s, iptLimits) {
				if stdin != "" {
					loads, lost = append(loads, name), false
				} else if lost {
					return "", errors.New("gone")
				}
			}
			return mem(ctx, stdin, name, args...)
		}
		m := NewManager(run, slog.New(slog.DiscardHandler))
		if err := m.ApplyLimits(ctx, speeds(1000, 1000)); err != nil || len(loads) > 0 {
			t.Fatalf("%s: before the rules: %v, %v", backend, loads, err)
		}
		if err := m.Apply(ctx, backend, spec(t)); err != nil {
			t.Fatal(err)
		}
		set := func(l *Limits) []string {
			t.Helper()
			loads = nil
			if err := m.ApplyLimits(ctx, l); err != nil {
				t.Fatalf("%s: %v", backend, err)
			}
			return loads
		}
		want := map[string][]string{BackendNFTables: {"nft"}, BackendIPTables: {"iptables-restore", "ip6tables-restore"}}[backend]
		if got := set(speeds(1000, 1000)); !slices.Equal(got[max(0, len(got)-len(want)):], want) {
			t.Errorf("%s: loaded with %v", backend, got)
		}
		if got := set(speeds(1000, 1000)); len(got) > 0 {
			t.Errorf("%s: the same limits are loaded again: %v", backend, got)
		}
		if got := set(speeds(1000, 2000)); !slices.Equal(got, want) {
			t.Errorf("%s: changed limits: %v", backend, got)
		}
		if gone, err := m.RestoreLimits(ctx); gone || err != nil {
			t.Errorf("%s: gone %t, %v", backend, gone, err)
		}
		loads, lost = nil, true
		if gone, err := m.RestoreLimits(ctx); !gone || err != nil || !slices.Equal(loads, want) {
			t.Errorf("%s: after they were removed: %t, %v, %v", backend, gone, err, loads)
		}
		// The rules of the clients are still those.
		if in4, in6 := m.Gone(ctx); in4 || in6 {
			t.Errorf("%s: the rules are taken for gone", backend)
		}
		if set(&Limits{Interface: "wg0"}); m.limits.marks != nil && strings.Join(m.limits.marks, "") != "" {
			t.Errorf("%s: %v", backend, m.limits)
		}
	}
}

func TestLimitsWithoutBackend(t *testing.T) {
	ctx := context.Background()
	m := NewManager(NewMemoryRunner(), slog.New(slog.DiscardHandler))
	if err := m.Apply(ctx, BackendNone, &Spec{Interface: "wg0"}); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyLimits(ctx, &Limits{Interface: "wg0"}); err != nil {
		t.Error(err)
	}
	if err := m.ApplyLimits(ctx, speeds(1000, 1000)); !errors.Is(err, ErrNoLimits) {
		t.Error(err)
	}
}
