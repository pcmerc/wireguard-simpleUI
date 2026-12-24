package firewall

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// The limits as the kernel takes them and the tools list them: in a network
// namespace of its own, where that is allowed.
func TestLimitsOnKernel(t *testing.T) {
	for _, backend := range []string{BackendNFTables, BackendIPTables} {
		t.Run(backend, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestLimitsOnKernelChild$", "-test.v")
			cmd.Env = append(os.Environ(), "WGSUI_TEST_LIMITS="+backend)
			cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
			if os.Getuid() != 0 {
				cmd.SysProcAttr.Cloneflags |= syscall.CLONE_NEWUSER
				cmd.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{HostID: os.Getuid(), Size: 1}}
				cmd.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{HostID: os.Getgid(), Size: 1}}
			}
			out, err := cmd.CombinedOutput()
			switch {
			case len(out) == 0:
				t.Skipf("no namespace: %v", err)
			case err != nil:
				t.Errorf("%v\n%s", err, out)
			case strings.Contains(string(out), "--- SKIP"):
				t.Skipf("%s", out)
			}
		})
	}
}

func TestLimitsOnKernelChild(t *testing.T) {
	backend := os.Getenv("WGSUI_TEST_LIMITS")
	if backend == "" {
		t.Skip("run by TestLimitsOnKernel")
	}
	ctx := context.Background()
	probe := map[string][]string{BackendNFTables: {"nft", "list", "ruleset"}, BackendIPTables: {"iptables", "-w", "-t", "mangle", "-S"}}[backend]
	if out, err := ExecRunner(ctx, "", probe[0], probe[1:]...); err != nil {
		t.Skipf("no access: %v %s", err, out)
	}
	pfx := netip.MustParsePrefix
	l := &Limits{Interface: "wg0", List: []Limit{
		{ID: "a1", Up: MinRate, Down: MaxRate, Members: []netip.Prefix{pfx("10.8.0.2/32"), pfx("192.168.9.0/24")}},
		{ID: "b2", Shared: true, Up: 1000, Down: 2000, Members: []netip.Prefix{pfx("10.8.0.2/32"), pfx("192.168.9.0/24"), pfx("10.8.0.3/32")}},
	}}
	if backend == BackendNFTables {
		l.List[0].Members = append(l.List[0].Members, pfx("fd00::2/128"))
	}
	// Up to a group with a limit for each of a thousand clients.
	for i := range 1000 {
		l.List = append(l.List, Limit{ID: fmt.Sprintf("c%x", i), Up: 512, Down: 512, Members: []netip.Prefix{pfx(fmt.Sprintf("10.9.%d.%d/32", i/250, i%250+1))}})
	}
	m := NewManager(ExecRunner, nil)
	b, err := New(backend, m.run)
	if err != nil {
		t.Fatal(err)
	}
	m.backend = b
	for _, list := range []*Limits{l, {Interface: "wg0", List: l.List[:2]}} {
		if err := m.ApplyLimits(ctx, list); err != nil {
			t.Fatal(err)
		}
		if gone, err := m.RestoreLimits(ctx); gone || err != nil {
			t.Fatalf("limits that are there were made again: %v", err)
		}
	}
	if backend == BackendNFTables {
		_, err = ExecRunner(ctx, "", "nft", "flush", "ruleset")
	} else {
		_, err = ExecRunner(ctx, "", "iptables", "-t", "mangle", "-F")
	}
	if err != nil {
		t.Fatal(err)
	}
	if gone, err := m.RestoreLimits(ctx); !gone || err != nil {
		t.Errorf("limits that were removed: %t %v", gone, err)
	}
	if err := m.ApplyLimits(ctx, &Limits{Interface: "wg0"}); err != nil {
		t.Fatal(err)
	}
	if b.LimitsInPlace(ctx, []string{"x", ""}) {
		t.Error("limits are left")
	}
	if out, _ := ExecRunner(ctx, "", probe[0], probe[1:]...); strings.Contains(strings.ToUpper(out), "LIMIT") {
		t.Errorf("left behind:\n%s", out)
	}
}
