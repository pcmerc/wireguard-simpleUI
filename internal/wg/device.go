package wg

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PeerStat is the runtime state of a peer.
type PeerStat struct {
	PublicKey       string
	Endpoint        string
	AllowedIPs      []netip.Prefix
	LatestHandshake time.Time
	RxBytes         int64 // bytes received from the peer
	TxBytes         int64 // bytes sent to the peer
}

// AddBytes adds traffic counters, stopping at the largest int64: a worker
// reports its own counters, which must not make a sum wrap around.
func AddBytes(a, b int64) int64 {
	a, b = max(a, 0), max(b, 0)
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// Device controls a WireGuard-compatible network interface.
type Device interface {
	Name() string
	Kind() string
	// Up ensures the interface exists with the given addresses and MTU.
	Up(ctx context.Context, addrs []netip.Prefix, mtu int) error
	// Sync applies a full device configuration without disrupting
	// unchanged peers.
	Sync(ctx context.Context, cfg DeviceConfig) error
	// Peers returns runtime statistics.
	Peers(ctx context.Context) ([]PeerStat, error)
	// Down removes the interface.
	Down(ctx context.Context) error
	// ClearPeers removes every peer of the interface, also ones this
	// process did not configure, whether or not it manages the interface.
	// An interface that does not exist has none.
	ClearPeers(ctx context.Context) error
	// RemovePeers removes the peers with these public keys and changes
	// nothing else. Unlike Sync it writes no file, so it still works when
	// the run directory cannot be written.
	RemovePeers(ctx context.Context, keys []string) error
	// RemoveOthers removes the other interfaces that have the private key
	// of this public key, and returns their names: one that an earlier run
	// left up, under the name it had then. If interfaces are not managed
	// here, only their peers are removed.
	RemoveOthers(ctx context.Context, publicKey string) ([]string, error)
}

// NewDevice returns the device for implementation (wireguard, amneziawg or
// mock). runDir holds short-lived configuration files (mode 0600).
func NewDevice(implementation, name, runDir string, manage bool, log *slog.Logger) (Device, error) {
	switch implementation {
	case "wireguard":
		return &cliDevice{name: name, tool: "wg", linkType: "wireguard", userspace: "wireguard-go", runDir: runDir, manage: manage, log: log}, nil
	case "amneziawg":
		return &cliDevice{name: name, tool: "awg", linkType: "amneziawg", userspace: "amneziawg-go", runDir: runDir, manage: manage, log: log}, nil
	case "mock":
		return newMockDevice(name), nil
	}
	return nil, fmt.Errorf("wg: unknown implementation %q", implementation)
}

// cliDevice drives the interface through iproute2 and wg/awg tools. Every
// command is executed directly (never through a shell) with validated
// arguments.
type cliDevice struct {
	name      string
	tool      string
	linkType  string
	userspace string
	runDir    string
	manage    bool
	log       *slog.Logger
	mu        sync.Mutex
}

func (d *cliDevice) Name() string { return d.name }
func (d *cliDevice) Kind() string { return d.linkType }

func run(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func (d *cliDevice) Up(ctx context.Context, addrs []netip.Prefix, mtu int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.manage {
		return nil
	}
	if _, err := run(ctx, "ip", "link", "show", "dev", d.name); err != nil {
		if _, err := run(ctx, "ip", "link", "add", "dev", d.name, "type", d.linkType); err != nil {
			// Fall back to the userspace implementation when the kernel
			// module is unavailable.
			if path, lerr := exec.LookPath(d.userspace); lerr == nil {
				d.log.Warn("kernel module unavailable, starting userspace implementation", "binary", d.userspace)
				if _, uerr := run(ctx, path, d.name); uerr != nil {
					return fmt.Errorf("wg: create interface: %v; userspace: %w", err, uerr)
				}
			} else {
				return fmt.Errorf("wg: create interface: %w", err)
			}
		}
	}
	if _, err := run(ctx, "ip", "address", "flush", "dev", d.name); err != nil {
		return err
	}
	for _, a := range addrs {
		if _, err := run(ctx, "ip", "address", "add", a.String(), "dev", d.name); err != nil {
			return err
		}
	}
	if mtu > 0 {
		if _, err := run(ctx, "ip", "link", "set", "dev", d.name, "mtu", strconv.Itoa(mtu)); err != nil {
			return err
		}
	}
	_, err := run(ctx, "ip", "link", "set", "dev", d.name, "up")
	return err
}

func (d *cliDevice) Sync(ctx context.Context, cfg DeviceConfig) error {
	data, err := cfg.Render()
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := os.MkdirAll(d.runDir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(d.runDir, "wg-*.conf")
	if err != nil {
		return err
	}
	path := f.Name()
	defer func() {
		// best effort: overwrite then remove the file holding the private key
		_ = os.WriteFile(path, make([]byte, len(data)), 0o600)
		_ = os.Remove(path)
	}()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_, err = run(ctx, d.tool, "syncconf", d.name, path)
	return err
}

func (d *cliDevice) Peers(ctx context.Context) ([]PeerStat, error) {
	out, err := run(ctx, d.tool, "show", d.name, "dump")
	if err != nil {
		return nil, err
	}
	return ParseDump(out)
}

// ParseDump parses `wg show <iface> dump` output. It fails rather than
// leave out peers it cannot read.
func ParseDump(out []byte) ([]PeerStat, error) {
	var peers []PeerStat
	sc := bufio.NewScanner(bytes.NewReader(out))
	// One line per peer; its allowed IPs have no limit.
	sc.Buffer(nil, max(len(out)+1, bufio.MaxScanTokenSize))
	first := true
	for sc.Scan() {
		if first { // interface line
			first = false
			continue
		}
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 8 {
			continue
		}
		p := PeerStat{PublicKey: f[0]}
		if f[2] != "(none)" {
			p.Endpoint = f[2]
		}
		if f[3] != "(none)" {
			for _, a := range strings.Split(f[3], ",") {
				if pfx, err := netip.ParsePrefix(a); err == nil {
					p.AllowedIPs = append(p.AllowedIPs, pfx)
				}
			}
		}
		if ts, err := strconv.ParseInt(f[4], 10, 64); err == nil && ts > 0 {
			p.LatestHandshake = time.Unix(ts, 0)
		}
		p.RxBytes, _ = strconv.ParseInt(f[5], 10, 64)
		p.TxBytes, _ = strconv.ParseInt(f[6], 10, 64)
		peers = append(peers, p)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("wg: reading the peers: %w", err)
	}
	return peers, nil
}

func (d *cliDevice) ClearPeers(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	out, err := run(ctx, d.tool, "show", d.name, "peers")
	if err != nil {
		if _, lerr := run(ctx, "ip", "link", "show", "dev", d.name); lerr != nil && strings.Contains(lerr.Error(), "does not exist") {
			return nil
		}
		return err
	}
	for _, key := range strings.Fields(string(out)) {
		if !ValidKey(key) {
			return fmt.Errorf("wg: unexpected peer key %q", key)
		}
		if _, err := run(ctx, d.tool, "set", d.name, "peer", key, "remove"); err != nil {
			return err
		}
	}
	return nil
}

func (d *cliDevice) RemovePeers(ctx context.Context, keys []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, key := range keys {
		if !ValidKey(key) {
			return fmt.Errorf("wg: unexpected peer key %q", key)
		}
		if _, err := run(ctx, d.tool, "set", d.name, "peer", key, "remove"); err != nil {
			return err
		}
	}
	return nil
}

func (d *cliDevice) RemoveOthers(ctx context.Context, publicKey string) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !ValidKey(publicKey) {
		return nil, errors.New("wg: invalid public key")
	}
	var removed []string
	// The implementation may have changed together with the name.
	for _, tool := range []string{"wg", "awg"} {
		if _, err := exec.LookPath(tool); err != nil && tool != d.tool {
			continue
		}
		out, err := run(ctx, tool, "show", "all", "public-key")
		if err != nil {
			if tool != d.tool {
				continue
			}
			return removed, err
		}
		for line := range strings.Lines(string(out)) {
			name, key, _ := strings.Cut(strings.TrimSpace(line), "\t")
			if name == d.name || key != publicKey {
				continue
			}
			old := &cliDevice{name: name, tool: tool, manage: d.manage}
			if err := old.Down(ctx); err != nil || !d.manage {
				if err := old.ClearPeers(ctx); err != nil {
					return removed, err
				}
			}
			removed = append(removed, name)
		}
	}
	return removed, nil
}

func (d *cliDevice) Down(ctx context.Context) error {
	if !d.manage {
		return nil
	}
	_, err := run(ctx, "ip", "link", "del", "dev", d.name)
	return err
}

// mockDevice simulates a WireGuard interface for development and demos. It
// fabricates handshakes and traffic for a subset of peers.
type mockDevice struct {
	name  string
	mu    sync.Mutex
	peers map[string]*PeerStat
	rng   *rand.Rand
}

func newMockDevice(name string) *mockDevice {
	return &mockDevice{name: name, peers: map[string]*PeerStat{}, rng: rand.New(rand.NewPCG(1, 2))}
}

func (m *mockDevice) Name() string                                  { return m.name }
func (m *mockDevice) Kind() string                                  { return "mock" }
func (m *mockDevice) Up(context.Context, []netip.Prefix, int) error { return nil }
func (m *mockDevice) Down(ctx context.Context) error                { return m.ClearPeers(ctx) }

func (m *mockDevice) ClearPeers(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.peers = map[string]*PeerStat{}
	return nil
}

func (m *mockDevice) RemoveOthers(context.Context, string) ([]string, error) { return nil, nil }

func (m *mockDevice) RemovePeers(_ context.Context, keys []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range keys {
		delete(m.peers, k)
	}
	return nil
}

func (m *mockDevice) Sync(_ context.Context, cfg DeviceConfig) error {
	if _, err := cfg.Render(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	next := map[string]*PeerStat{}
	for _, p := range cfg.Peers {
		if old, ok := m.peers[p.PublicKey]; ok {
			next[p.PublicKey] = old
		} else {
			next[p.PublicKey] = &PeerStat{PublicKey: p.PublicKey}
		}
		next[p.PublicKey].AllowedIPs = append([]netip.Prefix(nil), p.AllowedIPs...)
	}
	m.peers = next
	return nil
}

func (m *mockDevice) Peers(context.Context) ([]PeerStat, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	out := make([]PeerStat, 0, len(m.peers))
	for k, p := range m.peers {
		// deterministic subset of "online" peers based on the key
		if k[0]%3 != 0 {
			if p.LatestHandshake.IsZero() || now.Sub(p.LatestHandshake) > 100*time.Second {
				p.LatestHandshake = now.Add(-time.Duration(m.rng.IntN(60)) * time.Second)
			}
			if p.Endpoint == "" {
				p.Endpoint = fmt.Sprintf("203.0.113.%d:%d", 10+m.rng.IntN(200), 40000+m.rng.IntN(20000))
			}
			p.RxBytes += int64(m.rng.IntN(400_000))
			p.TxBytes += int64(m.rng.IntN(2_000_000))
		}
		out = append(out, *p)
	}
	return out, nil
}

// ErrNotSupported is returned by operations a device cannot perform.
var ErrNotSupported = errors.New("wg: not supported")
