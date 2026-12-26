package wg

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// What a device does when any of its commands fails: in a network namespace of
// its own, where that is allowed and there is an implementation.
func TestDeviceFaults(t *testing.T) { inNamespace(t, "TestDeviceFaultsChild") }

func TestDeviceFaultsChild(t *testing.T) {
	name := os.Getenv("WGSUI_TEST_DEVICE")
	if name == "" {
		t.Skip("run by TestDeviceFaults")
	}
	t.Run("up", func(t *testing.T) { upFaults(t, name) })
	t.Run("routes", func(t *testing.T) { routeFaults(t, name) })
	t.Run("marked", func(t *testing.T) { markedFaults(t, name, name+"x") })
}

// failNth makes the nth command from now on fail (0: none).
type failNth struct{ dir string }

func newFailNth(t *testing.T) *failNth {
	f := &failNth{t.TempDir()}
	for _, tool := range []string{"ip", "wg"} {
		real, err := exec.LookPath(tool)
		if err != nil {
			t.Skip(err)
		}
		s := fmt.Sprintf(`#!/bin/sh
n=$(cat %[1]s/n); c=$(cat %[1]s/c); c=$((c+1)); echo $c > %[1]s/c; echo "$c %[2]s $*" >> %[1]s/log
if [ "$c" = "$n" ]; then echo "made to fail" >&2; exit 1; fi
exec %[3]s "$@"
`, f.dir, tool, real)
		if err := os.WriteFile(filepath.Join(f.dir, tool), []byte(s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.set(0)
	t.Setenv("PATH", f.dir+":"+os.Getenv("PATH"))
	return f
}

func (f *failNth) set(n int) {
	_ = os.WriteFile(f.dir+"/n", []byte(strconv.Itoa(n)), 0o600)
	_ = os.WriteFile(f.dir+"/c", []byte("0"), 0o600)
	_ = os.WriteFile(f.dir+"/log", nil, 0o600)
}

func (f *failNth) count() int {
	b, _ := os.ReadFile(f.dir + "/c")
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

func (f *failNth) what(n int) string {
	b, _ := os.ReadFile(f.dir + "/log")
	for l := range strings.Lines(string(b)) {
		if strings.HasPrefix(l, strconv.Itoa(n)+" ") {
			return strings.TrimSpace(l)
		}
	}
	return "?"
}

// tool runs a command as it is, without what failNth does to it.
func tool(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command(args[0], args[1:]...)
	if dir, path, ok := strings.Cut(os.Getenv("PATH"), ":"); ok && strings.HasPrefix(dir, os.TempDir()) {
		for _, d := range filepath.SplitList(path) {
			if _, err := os.Stat(filepath.Join(d, args[0])); err == nil {
				cmd.Path, cmd.Err = filepath.Join(d, args[0]), nil
				break
			}
		}
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %v %s", args, err, out)
	}
	return string(out)
}

// upped returns a device that is up, or skips the test.
func upped(t *testing.T, name string, addr ...netip.Prefix) *cliDevice {
	t.Helper()
	d, err := newDevice("wireguard", name, t.TempDir(), true, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Up(t.Context(), addr, 1380); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = d.Down(context.Background()) })
	return d.(*cliDevice)
}

// An interface that comes up is as it has to be, whatever failed the time
// before, keeps its clients while it is up, and never comes up with them after
// something set it down.
func upFaults(t *testing.T, name string) {
	ctx := t.Context()
	addr := []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24")}
	d := upped(t, name, addr...)
	f := newFailNth(t)
	kp, _ := GenerateKeyPair()
	p1, _ := GenerateKeyPair()
	p2, _ := GenerateKeyPair()
	cfg := DeviceConfig{PrivateKey: kp.Private, ListenPort: 51999, Peers: []ServerPeer{
		{PublicKey: p1.Public, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}},
		{PublicKey: p2.Public, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.3/32")}}}}
	peers := func() int { return len(strings.Fields(tool(t, "wg", "show", name, "peers"))) }
	link := func() string { return tool(t, "ip", "link", "show", "dev", name) }

	// From nothing.
	for n := 1; ; n++ {
		if err := d.Down(ctx); err != nil {
			t.Fatal(err)
		}
		d.up, d.absent, d.usable = false, false, false
		f.set(n)
		_ = d.Up(ctx, addr, 1380)
		made, what := f.count(), f.what(n)
		f.set(0)
		if n > made {
			break
		}
		if err := d.Up(ctx, addr, 1380); err != nil {
			t.Fatalf("again: %v", err)
		}
		if l := link(); !isUp([]byte(l)) || !strings.Contains(l, "mtu 1380") || !strings.Contains(l, "alias "+ownerMark) {
			t.Errorf("after %s: %s", what, l)
		}
		if a := tool(t, "ip", "-4", "address", "show", "dev", name); strings.Count(a, "inet ") != 1 {
			t.Errorf("after %s: %s", what, a)
		}
	}
	if err := d.Sync(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if peers() != 2 {
		t.Fatal(peers())
	}
	d.up = true
	// Again, with clients; and after something set it down.
	for _, down := range []bool{false, true} {
		for n := 1; ; n++ {
			f.set(0)
			if err := d.Up(ctx, addr, 1380); err != nil {
				t.Fatal(err)
			}
			if err := d.Sync(ctx, cfg); err != nil {
				t.Fatal(err)
			}
			d.up = true
			if down {
				tool(t, "ip", "link", "set", "dev", name, "down")
			}
			f.set(n)
			_ = d.Up(ctx, addr, 1380)
			made, what := f.count(), f.what(n)
			f.set(0)
			np, up := peers(), isUp([]byte(link()))
			if down && up && np > 0 {
				t.Errorf("came up with its clients after %s", what)
			}
			if !down && np != 2 {
				t.Errorf("clients lost after %s: %d", what, np)
			}
			if n > made {
				break
			}
		}
	}
}

// The routes are those asked for, except to all and to this host, whatever
// failed the time before, and somebody else's stay.
func routeFaults(t *testing.T, name string) {
	ctx := t.Context()
	d := upped(t, name, netip.MustParsePrefix("10.98.0.1/24"))
	f := newFailNth(t)
	pre := func(l ...string) (out []netip.Prefix) {
		for _, s := range l {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	have := func() string {
		return strings.Join(strings.Fields(tool(t, "ip", "-4", "route", "show", "dev", name, "proto", routeProto)+tool(t, "ip", "-6", "route", "show", "dev", name, "proto", routeProto)), " ")
	}
	// Somebody else's routes stay.
	tool(t, "ip", "route", "add", "10.77.0.0/16", "dev", name, "proto", "static")
	_ = d.Route(ctx, pre("10.50.0.0/16", "192.168.7.9/32", "10.60.1.7/24", "0.0.0.0/0", "127.0.0.0/16", "fd55::/64", "fd98::/80", "::/0", "10.50.0.0/16"))
	if h := have(); !strings.Contains(h, "10.50.0.0/16") || !strings.Contains(h, "192.168.7.9 ") || !strings.Contains(h, "10.60.1.0/24") || strings.Contains(h, "default") {
		t.Error(h)
	}
	all := pre("10.50.0.0/16", "192.168.7.9/32", "10.61.0.0/24")
	for n := 1; ; n++ {
		f.set(0)
		if err := d.Route(ctx, pre("10.50.0.0/16", "10.60.1.0/24")); err != nil {
			t.Fatal(err)
		}
		f.set(n)
		err := d.Route(ctx, all)
		made, what := f.count(), f.what(n)
		f.set(0)
		if err := d.Route(ctx, all); err != nil {
			t.Errorf("again: %v", err)
		}
		if h := have(); strings.Contains(h, "10.60") || !strings.Contains(h, "10.61.0.0/24") || !strings.Contains(h, "192.168.7.9") {
			t.Errorf("after: %s", h)
		}
		if n > made {
			break
		}
		if err == nil && !strings.Contains(what, "ip -6") { // without IPv6 there are none
			t.Errorf("no error although %s failed", what)
		}
	}
	if err := d.Route(ctx, nil); err != nil || have() != "" {
		t.Errorf("%v %s", err, have())
	}
	if !strings.Contains(tool(t, "ip", "route"), "10.77.0.0/16") {
		t.Error("the other route is gone")
	}
}

// An interface of this program that was left behind with clients is found, or
// it is said that nobody knows.
func markedFaults(t *testing.T, name, other string) {
	ctx := t.Context()
	a, b := upped(t, name, netip.MustParsePrefix("10.97.0.1/24")), upped(t, other, netip.MustParsePrefix("10.97.1.1/24"))
	f := newFailNth(t)
	if m, err := a.Marked(ctx); err != nil || len(m) != 0 {
		t.Errorf("without clients: %v %v", m, err)
	}
	kp, _ := GenerateKeyPair()
	p, _ := GenerateKeyPair()
	if err := b.Sync(ctx, DeviceConfig{PrivateKey: kp.Private, Peers: []ServerPeer{{PublicKey: p.Public, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.97.1.2/32")}}}}); err != nil {
		t.Fatal(err)
	}
	if m, err := a.Marked(ctx); err != nil || len(m) != 1 || m[0] != other {
		t.Errorf("with clients: %v %v", m, err)
	}
	for n := 1; n <= 3; n++ {
		f.set(n)
		m, err := a.Marked(ctx)
		if err == nil && len(m) == 0 {
			t.Errorf("not said")
		}
	}
	f.set(0)
	if m, err := a.RemoveOthers(ctx, kp.Public); err != nil || len(m) != 1 {
		t.Errorf("%v %v", m, err)
	}
}
