package wg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// The device as the kernel, iproute2 and wg have it: in a network namespace
// of its own, where that is allowed and there is an implementation.
func TestDeviceOnKernel(t *testing.T) { inNamespace(t, "TestDeviceOnKernelChild") }

// inNamespace runs the test child in a network namespace of its own.
func inNamespace(t *testing.T, child string) {
	t.Helper()
	for _, tool := range []string{"ip", "wg"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(err)
		}
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+child+"$", "-test.v")
	cmd.Env = append(os.Environ(), fmt.Sprintf("WGSUI_TEST_DEVICE=wgt%d", os.Getpid()))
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
}

func TestDeviceOnKernelChild(t *testing.T) {
	name := os.Getenv("WGSUI_TEST_DEVICE")
	if name == "" {
		t.Skip("run by TestDeviceOnKernel")
	}
	ctx := context.Background()
	ip := func(args ...string) string {
		t.Helper()
		out, err := run(ctx, "ip", args...)
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	must := func(out []byte, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	pfx := netip.MustParsePrefix
	d, err := NewDevice("wireguard", name, t.TempDir(), true, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	own, _ := GenerateKeyPair()
	other, _ := GenerateKeyPair()
	if at, err := d.Check(ctx, own.Public); at != Absent || err != nil {
		t.Fatalf("before it is there: %d %v", at, err)
	}
	if err := d.Up(ctx, []netip.Prefix{pfx("10.7.0.1/24")}, 1400); err != nil {
		t.Skip(err)
	}
	defer func() { _ = d.Down(ctx) }()
	if err := d.Sync(ctx, DeviceConfig{PrivateKey: other.Private, Peers: []ServerPeer{{PublicKey: own.Public, AllowedIPs: []netip.Prefix{pfx("10.7.0.2/32")}}}}); err != nil {
		t.Fatal(err)
	}
	// One that this program brought up may have another key: it is to be
	// brought up again.
	if at, err := d.Check(ctx, own.Public); at != Stale || err != nil {
		t.Errorf("one of this program: %d %v", at, err)
	}
	if at, err := d.Check(ctx, other.Public); at != Present || err != nil {
		t.Errorf("one of this program, with its key: %d %v", at, err)
	}
	// If it could not be marked, it is told by its number.
	ip("link", "set", "dev", name, "alias", "")
	number, _, _ := strings.Cut(ip("link", "show", "dev", name), ":")
	c := d.(*countedDevice).Device.(*cliDevice)
	for as, want := range map[string]Presence{number: Present, number + "1": Stale} {
		c.unmarked = as
		if at, err := d.Check(ctx, other.Public); at != want || err != nil {
			t.Errorf("not marked, number %s for %s: %d %v", as, number, at, err)
		}
	}
	c.unmarked = ""
	var foreign *ForeignError
	if at, err := d.Check(ctx, own.Public); at != Vacant || !errors.As(err, &foreign) || foreign.PublicKey != other.Public || foreign.Peers != 1 {
		t.Errorf("another server's: %d %v", at, err)
	}
	if at, err := d.Check(ctx, other.Public); at != Stale || err != nil {
		t.Errorf("with the key: %d %v", at, err)
	}
	// One that somebody set down is to be brought up again, which may have
	// clients.
	ip("link", "set", "dev", name, "down")
	if at, err := d.Check(ctx, other.Public); at != SetDown || err != nil {
		t.Errorf("set down, not marked: %d %v", at, err)
	}
	ip("link", "set", "dev", name, "alias", ownerMark)
	for _, key := range []string{own.Public, other.Public} {
		if at, err := d.Check(ctx, key); at != SetDown || err != nil {
			t.Errorf("set down: %d %v", at, err)
		}
	}
	if err := d.Up(ctx, []netip.Prefix{pfx("10.7.0.1/24")}, 1400); err != nil {
		t.Fatal(err)
	}
	if at, err := d.Check(ctx, other.Public); at != Present || err != nil {
		t.Errorf("up again: %d %v", at, err)
	}
	// Up does not bring it up with clients if it was set down since Check.
	peers := func() int { return len(strings.Fields(must(run(ctx, "wg", "show", name, "peers")))) }
	if err := d.Up(ctx, []netip.Prefix{pfx("10.7.0.1/24")}, 1400); err != nil || peers() != 1 {
		t.Errorf("still up: %v, %d clients", err, peers())
	}
	ip("link", "set", "dev", name, "down")
	if err := d.Up(ctx, []netip.Prefix{pfx("10.7.0.1/24")}, 1400); err != nil || peers() != 0 || !isUp([]byte(ip("link", "show", "dev", name))) {
		t.Errorf("set down since: %v, %d clients", err, peers())
	}
	if err := d.Sync(ctx, DeviceConfig{PrivateKey: other.Private, Peers: []ServerPeer{{PublicKey: own.Public, AllowedIPs: []netip.Prefix{pfx("10.7.0.2/32")}}}}); err != nil {
		t.Fatal(err)
	}
	// Another installation sees it by its mark, as long as it has clients.
	second, err := NewDevice("wireguard", name+"b", t.TempDir(), true, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := second.Marked(ctx); err != nil || !slices.Equal(got, []string{name}) {
		t.Errorf("marked: %v %v", got, err)
	}
	if got, err := d.Marked(ctx); err != nil || len(got) != 0 {
		t.Errorf("marked, its own: %v %v", got, err)
	}
	// What goes through the tunnel of another server is not in this one's.
	for from, want := range map[string]bool{name: true, name + "b": false} {
		if got := Tunnelled(ctx, netip.MustParseAddr("10.7.0.2"), from, ""); got != want {
			t.Errorf("through the tunnel of %s: %t", from, got)
		}
	}
	if !Tunnelled(ctx, netip.MustParseAddr("10.7.0.2"), name+"b", other.Public) || Tunnelled(ctx, netip.MustParseAddr("10.7.0.2"), name+"b", own.Public) {
		t.Error("through the tunnel of the server with this key")
	}
	// What cannot be said is not "there is none".
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if at, err := d.Check(ended, own.Public); err == nil || errors.As(err, &foreign) {
		t.Errorf("a command that failed: %d %v", at, err)
	}

	ip("link", "set", "dev", "lo", "up")
	ip("address", "add", "192.168.77.1/24", "dev", "lo") // a network of the host
	ip("route", "add", "192.168.50.0/24", "dev", "lo")   // a route of the host
	to := func(addr string) string {
		t.Helper()
		out, err := run(ctx, "ip", "route", "get", addr)
		if err != nil {
			return "none"
		}
		_, dev, _ := strings.Cut(string(out), " dev ")
		return strings.Fields(dev + " ?")[0]
	}
	err = d.Route(ctx, []netip.Prefix{pfx("192.168.9.0/24"), pfx("192.168.77.128/25"), pfx("128.0.0.0/1"), pfx("10.9.0.5/32"), pfx("192.168.50.0/24")})
	if err == nil || !strings.Contains(err.Error(), "192.168.77.128/25") || !strings.Contains(err.Error(), "128.0.0.0/1") || strings.Contains(err.Error(), "192.168.9.0") {
		t.Errorf("networks that get no route: %v", err)
	}
	for addr, want := range map[string]string{"192.168.9.5": name, "10.9.0.5": name, "10.7.0.2": name, "192.168.50.1": "lo", "192.168.77.200": "lo", "203.0.113.1": "none"} {
		if got := to(addr); got != want {
			t.Errorf("%s goes to %s, want %s", addr, got, want)
		}
	}
	if err := d.Route(ctx, []netip.Prefix{pfx("192.168.9.0/24")}); err != nil {
		t.Error(err)
	}
	if to("192.168.9.5") != name || to("10.9.0.5") != "none" {
		t.Errorf("routes: %s", ip("route", "show"))
	}
	if err := d.ClearPeers(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := second.Marked(ctx); err != nil || len(got) != 0 {
		t.Errorf("marked, without clients: %v %v", got, err)
	}
	if err := d.Route(ctx, nil); err != nil || strings.Contains(ip("route", "show"), "proto 167") {
		t.Errorf("no routes: %v %s", err, ip("route", "show"))
	}
	if err := d.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if at, err := d.Check(ctx, own.Public); at != Absent || err != nil {
		t.Errorf("removed: %d %v", at, err)
	}
	// One that comes between Check and Up is another server's.
	ip("link", "add", name, "type", "veth", "peer", "name", "peer0")
	ip("address", "add", "10.8.0.1/24", "dev", name)
	if err := d.Up(ctx, []netip.Prefix{pfx("10.7.0.1/24")}, 1400); err == nil || !strings.Contains(ip("address", "show", "dev", name), "10.8.0.1/24") {
		t.Errorf("taken from another server: %v", err)
	}
	// One that cannot be read stays, unless this program made it: then
	// with another implementation.
	if d, err = NewDevice("wireguard", name, t.TempDir(), true, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if at, err := d.Check(ctx, own.Public); at != Vacant || err == nil {
		t.Errorf("not a WireGuard interface: %d %v", at, err)
	}
	ip("link", "set", "dev", name, "alias", ownerMark)
	if at, err := d.Check(ctx, own.Public); at != Absent || err != nil {
		t.Errorf("made with another implementation: %d %v", at, err)
	}
	if err := d.Up(ctx, []netip.Prefix{pfx("10.7.0.1/24")}, 1400); err != nil {
		t.Error(err)
	}
	if at, err := d.Check(ctx, own.Public); at != Present || err != nil {
		t.Errorf("made again: %d %v", at, err)
	}
}
