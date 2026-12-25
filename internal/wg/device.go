package wg

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// PeerStat is the runtime state of a peer.
type PeerStat struct {
	PublicKey       string
	Endpoint        string
	AllowedIPs      []netip.Prefix
	LatestHandshake time.Time
	RxBytes         int64 // bytes received from the peer
	TxBytes         int64 // bytes sent to the peer
	// Added is when this program added the peer, so its counters began at 0
	// then; zero: it was there before, or that is not known.
	Added time.Time
	// AddedThere is Added by the clock of a worker, which this server's can
	// differ from: the same in every reading of the peer, 0 when not known.
	AddedThere int64
	// Run tells apart the runs of a worker's program that report the peer.
	Run string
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
	// Check says whose the interface is. The error is a *ForeignError when
	// it belongs to another WireGuard server: one with clients, a key other
	// than publicKey, and no mark of Up, or when another installation of this
	// program runs, whatever its interface. One that is not managed here is
	// otherwise always the right one.
	Check(ctx context.Context, publicKey string) (Presence, error)
	// Claim says to other installations of this program on the host that this
	// one serves clients there, and is a *ForeignError when one of them does
	// already. It comes before Up and any firewall rule, once nothing else
	// speaks against serving: one that serves nobody must not keep the others
	// from it.
	Claim() error
	// Up ensures the interface exists with the given addresses and MTU, and
	// marks it as one of this program.
	Up(ctx context.Context, addrs []netip.Prefix, mtu int) error
	// Sync applies a full device configuration without disrupting
	// unchanged peers.
	Sync(ctx context.Context, cfg DeviceConfig) error
	// Route makes the host send what is for nets to the interface, and no
	// longer what an earlier call had. Of the host's own routes, those to
	// the same or a smaller network go first. Networks inside one of the
	// host are left out and named in the error. It does nothing when
	// interfaces are not managed here.
	Route(ctx context.Context, nets []netip.Prefix) error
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
	// here, only their peers are removed. One that another process of this
	// program serves stays, and is an error if it has clients.
	RemoveOthers(ctx context.Context, publicKey string) ([]string, error)
	// Marked returns the names of the other interfaces that have the mark
	// of Up, and clients: of an earlier installation of this program on the
	// host, or of a second one, with another key.
	Marked(ctx context.Context) ([]string, error)
}

// NewDevice returns the device for implementation (wireguard, amneziawg or
// mock). runDir holds short-lived configuration files (mode 0600).
func NewDevice(implementation, name, runDir string, manage bool, log *slog.Logger) (Device, error) {
	dev, err := newDevice(implementation, name, runDir, manage, log)
	if err != nil {
		return nil, err
	}
	return Counted(dev), nil
}

func newDevice(implementation, name, runDir string, manage bool, log *slog.Logger) (Device, error) {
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
	absent    bool    // there was no interface when Check looked last
	usable    bool    // the tool can read the interface that is there
	up        bool    // it was up when Check looked last
	unmarked  string  // the number of the interface, if marking it failed
	served    claimed // the interface
	host      claimed // the firewall rules of the host
	serve     bool    // whether the two are claimed, or only looked at
}

func (d *cliDevice) Name() string { return d.name }
func (d *cliDevice) Kind() string { return d.linkType }

func run(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	// With LOG_LEVEL the userspace implementation writes to the output of the
	// command that started it for as long as it runs, instead of closing it.
	cmd.Env = slices.DeleteFunc(secure.CommandEnv(), func(v string) bool { return strings.HasPrefix(v, "LOG_LEVEL=") })
	cmd.WaitDelay = 5 * time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if errors.Is(err, exec.ErrWaitDelay) { // it succeeded, but not all that it started ended
		err = nil
	}
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// ownerMark is the alias of the interfaces that Up brought up.
const ownerMark = "wireguard-simpleui"

// Presence is whose the interface is that has the device's name.
type Presence int

const (
	Absent  Presence = iota // there is none
	Vacant                  // one without clients that is not known to be of this server
	Stale                   // one of this server's that Up did not bring up
	SetDown                 // one of this server's that is not up, but has the clients it had
	Present                 // the one that Up brought up
)

// ForeignError says that the interface belongs to another WireGuard server
// on this host.
type ForeignError struct {
	Interface, PublicKey string
	Peers                int
	// Process is set when the server is another installation of this program
	// that runs, and says which. PublicKey is only set then if it can be read.
	Process string
	// Elsewhere: that installation serves another interface of the host, and
	// none serves this one.
	Elsewhere bool
	// Gone: it ran until a moment ago, and may only be restarting.
	Gone bool
}

func (e *ForeignError) Error() string {
	if e.Process != "" {
		return fmt.Sprintf("another installation of wireguard-simpleui serves clients on this host (%s), so this one serves none: the firewall rules of one would replace those of the other; stop one of them and restart the other, or give each a network of its own, as in a container",
			e.Process)
	}
	return fmt.Sprintf("the interface %s belongs to another WireGuard server on this host (public key %s, peers: %d) and was left alone; choose another name for the interface of this server (WGSUI_WG_INTERFACE) or, if it is no longer used, remove it (ip link del %s)",
		e.Interface, e.PublicKey, e.Peers, e.Interface)
}

// noDevice reports whether err is that of ip for an interface that does not
// exist, and no other failure.
func noDevice(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "does not exist") || strings.Contains(err.Error(), "Cannot find device"))
}

// otherWait is for how long a name that another installation had claimed is
// left to it once that is gone: it may only be restarting.
const otherWait = 5 * time.Minute

// hostClaim is what the installation claims that sets the firewall rules of
// the host. No interface can have this name.
const hostClaim = "/host"

// claimed is a name that this process has claimed, or looks at.
type claimed struct {
	held    bool   // no other process of this program has it
	other   string // the one that did
	seen    time.Time
	unknown bool   // whether another has it could not be told
	warned  string // why, as logged last
}

// get claims name if take is set, unless that is done, and otherwise looks who
// has it. It returns the other process that does, "" for none, or that did
// until a moment ago (gone). Who has it may not be known, as when a process of
// another user took the name: that must not keep this server from its work,
// but the name is not held then, and claimed again the next time.
func (c *claimed) get(name string, take bool, log *slog.Logger) (other string, gone bool) {
	if c.held {
		return "", false
	}
	var err error
	wait := c.other != "" && time.Since(c.seen) < otherWait
	if wait || !take {
		other, err = claimedBy(name) // so that the other one can have it again
	} else {
		other, err = claim(name)
	}
	if other != "" {
		c.other, c.seen, c.unknown = other, time.Now(), false
		return other, false
	}
	if c.unknown = err != nil; c.unknown && c.warned != err.Error() {
		c.warned = err.Error()
		log.Warn("whether another installation of this program serves this host is not known", "name", strings.TrimPrefix(name, "/"), "err", err)
	}
	if wait {
		return c.other, true
	}
	c.held = take && err == nil
	return "", false
}

// giveBack lets others claim name again.
func (c *claimed) giveBack(name string) {
	if c.held {
		unclaim(name)
		c.held = false
	}
}

// others makes sure that no other installation of this program on the host
// serves the interface, also one with another key, nor another interface
// (d.mu held). Two would take the interface from each other all the time, and
// the firewall rules have the same names: those of one replace the other's,
// and say nothing of its clients.
func (d *cliDevice) others() *ForeignError {
	if d.serve {
		by, gone := d.served.get(d.name, true, d.log)
		elsewhere := by == ""
		if elsewhere {
			by, gone = d.host.get(hostClaim, true, d.log)
		}
		if by == "" {
			return nil
		}
		d.serve = false
		d.served.giveBack(d.name)
		d.host.giveBack(hostClaim)
		return &ForeignError{Interface: d.name, Process: by, Elsewhere: elsewhere, Gone: gone}
	}
	// In the other order than they are claimed: who has the host has the
	// interface that it serves by then.
	host, hostGone := d.host.get(hostClaim, false, d.log)
	by, gone := d.served.get(d.name, false, d.log)
	if by != "" && (!gone || host == "" || hostGone) {
		return &ForeignError{Interface: d.name, Process: by, Gone: gone}
	}
	if host != "" {
		// Somebody else can have the interface's name: then it can be the one
		// that this installation serves.
		return &ForeignError{Interface: d.name, Process: host, Elsewhere: !d.served.unknown, Gone: hostGone}
	}
	return nil
}

func (d *cliDevice) Claim() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.serve = true
	if err := d.others(); err != nil {
		return err
	}
	return nil
}

func (d *cliDevice) Check(ctx context.Context, publicKey string) (Presence, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.others(); err != nil {
		if out, rerr := run(ctx, d.tool, "show", d.name, "public-key"); rerr == nil {
			err.PublicKey = strings.TrimSpace(string(out))
		}
		return Vacant, err
	}
	if !d.manage {
		return Present, nil
	}
	d.absent, d.up = false, false
	out, err := run(ctx, "ip", "-d", "link", "show", "dev", d.name)
	if noDevice(err) {
		d.absent, d.usable = true, false
		// The userspace implementation still answers to this name when its
		// interface was given another one, for which there are no rules.
		if out, err := run(ctx, d.tool, "show", d.name, "public-key"); err == nil && publicKey != "" && strings.TrimSpace(string(out)) == publicKey {
			switch n, err := d.clearPeers(ctx); {
			case err != nil:
				return Absent, fmt.Errorf("wg: the interface %s was given another name; disconnecting its clients failed: %w", d.name, err)
			case n > 0:
				d.log.Error("the interface was given another name, for which there are no firewall rules: its clients were disconnected; give it its name back, or remove it", "interface", d.name)
			}
		}
		return Absent, nil
	} else if err != nil {
		return Absent, fmt.Errorf("wg: looking for the interface %s: %w", d.name, err)
	}
	marked, sameType := false, false
	d.up = isUp(out)
	present, stale := Present, Stale
	if !d.up {
		present, stale = SetDown, SetDown
	}
	for line := range strings.Lines(string(out)) {
		line = strings.TrimSpace(line)
		marked = marked || line == "alias "+ownerMark
		sameType = sameType || line == d.linkType || strings.HasPrefix(line, d.linkType+" ")
	}
	number, _, _ := strings.Cut(string(out), ":")
	noMark := d.unmarked != "" && d.unmarked == number
	key, err := run(ctx, d.tool, "show", d.name, "public-key")
	var exit *exec.ExitError
	switch {
	case err == nil:
		d.usable = true
	case marked && !sameType && !d.usable && errors.As(err, &exit) && exit.Exited():
		// The other implementation made it, before the setting was
		// changed. Its clients could not be removed any more. One that
		// could be read before is not of those, and a tool that could not
		// run, or not to its end, says nothing of the interface.
		d.log.Warn("removing the interface that this server made with another implementation", "interface", d.name, "err", err)
		if _, err := run(ctx, "ip", "link", "del", "dev", d.name); err != nil {
			return Present, err
		}
		d.absent = true
		return Absent, nil
	default:
		if !marked && !noMark {
			present = Vacant // not known to be of this server
		}
		return present, fmt.Errorf("wg: the interface %s exists, but is not one of %s, or cannot be read: %w", d.name, d.linkType, err)
	}
	k := strings.TrimSpace(string(key))
	if marked {
		// With another key it was made by an earlier installation, or the key
		// is new, or something else changed it.
		if ValidKey(k) && k != publicKey {
			return stale, nil
		}
		return present, nil
	}
	// One that a version without the mark brought up has the key, or no peers.
	switch {
	case k == publicKey && noMark:
		return present, nil
	case k == publicKey:
		return stale, nil
	case ValidKey(k):
		peers, err := run(ctx, d.tool, "show", d.name, "peers")
		if err != nil {
			return Vacant, err
		}
		if n := len(strings.Fields(string(peers))); n > 0 {
			return Vacant, &ForeignError{Interface: d.name, PublicKey: k, Peers: n}
		}
	}
	return Vacant, nil
}

// isUp reports whether an interface is up, from what ip says about it.
func isUp(link []byte) bool {
	_, flags, _ := strings.Cut(string(link), "<")
	flags, _, _ = strings.Cut(flags, ">")
	return slices.Contains(strings.Split(flags, ","), "UP")
}

// defaultMTU is what WireGuard gives a new interface.
const defaultMTU = 1420

func (d *cliDevice) Up(ctx context.Context, addrs []netip.Prefix, mtu int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.manage {
		return nil
	}
	// Where Check found none, one that is there by now is not this server's.
	absent := d.absent
	if !absent {
		if _, err := run(ctx, "ip", "link", "show", "dev", d.name); noDevice(err) {
			absent = true
		} else if err != nil {
			return fmt.Errorf("wg: looking for the interface %s: %w", d.name, err)
		}
	}
	if absent {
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
		d.absent, d.usable = false, true
	}
	if _, err := run(ctx, "ip", "address", "flush", "dev", d.name); err != nil {
		return err
	}
	for _, a := range addrs {
		if _, err := run(ctx, "ip", "address", "add", a.String(), "dev", d.name); err != nil {
			return err
		}
	}
	if _, err := run(ctx, "ip", "link", "set", "dev", d.name, "mtu", strconv.Itoa(cmp.Or(mtu, defaultMTU))); err != nil {
		return err
	}
	_, err := run(ctx, "ip", "link", "set", "dev", d.name, "alias", ownerMark)
	if d.unmarked = ""; err != nil {
		d.log.Warn("marking the interface failed", "interface", d.name, "err", err)
		// One that is there later is this one if it has the same number.
		if out, err := run(ctx, "ip", "link", "show", "dev", d.name); err == nil {
			d.unmarked, _, _ = strings.Cut(string(out), ":")
		}
	}
	if d.up && !absent {
		// Setting it up does nothing, unless something else set it down
		// since Check. It then has clients that nothing may restrict any
		// more, as after a SetDown, and must not come up with them.
		out, err := run(ctx, "ip", "link", "show", "dev", d.name)
		if err != nil || isUp(out) {
			return err
		}
		if _, err := d.clearPeers(ctx); err != nil {
			return fmt.Errorf("wg: the interface %s was set down; removing its clients before it comes up again: %w", d.name, err)
		}
	}
	_, err = run(ctx, "ip", "link", "set", "dev", d.name, "up")
	return err
}

// The routes of Route are told apart from others by their protocol number,
// one that no program is known to use, and the metric lets every other route
// to the same network go first. A route to a smaller network goes before all
// of them, whatever its metric: a network that is listed also goes before
// the host's default route.
const (
	routeProto  = "167"
	routeMetric = "30000"
)

// Routable reports whether Route takes n: a network, not most of the
// internet. A default route into the tunnel would cut the host off.
func Routable(n netip.Prefix) bool {
	if n.Addr().Is4() {
		return n.Bits() >= 8
	}
	return n.Bits() >= 7 // fc00::/7
}

// routeErrors collects the networks that got no route, by why.
type routeErrors struct {
	why  []string
	nets map[string][]string
}

func (e *routeErrors) add(n netip.Prefix, why string) {
	if e.nets == nil {
		e.nets = map[string][]string{}
	}
	if e.nets[why] == nil {
		e.why = append(e.why, why)
	}
	e.nets[why] = append(e.nets[why], n.String())
}

func (e *routeErrors) err() error {
	var out []string
	for i, why := range e.why {
		nets := e.nets[why]
		if i == 3 {
			out = append(out, "…")
			break
		}
		if len(nets) > 5 {
			nets = append(nets[:5:5], fmt.Sprintf("%d more", len(nets)-5))
		}
		out = append(out, strings.Join(nets, ", ")+": "+why)
	}
	if out == nil {
		return nil
	}
	return errors.New(strings.Join(out, "; "))
}

func (d *cliDevice) Route(ctx context.Context, nets []netip.Prefix) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.manage {
		return nil
	}
	var failed routeErrors
	want := map[netip.Prefix]bool{}
	if len(nets) > 0 {
		own, err := HostNetworks(d.name, "")
		if err != nil {
			return fmt.Errorf("wg: reading the networks of the host: %w", err)
		}
		for _, n := range nets {
			n = n.Masked()
			if !Routable(n) {
				failed.add(n, "the network is too large")
			} else if ContainedIn(n, own) {
				failed.add(n, "this server is itself in the network")
			} else {
				want[n] = true
			}
		}
	}
	for _, family := range []string{"-4", "-6"} {
		out, err := run(ctx, "ip", family, "route", "show", "dev", d.name, "proto", routeProto)
		if err != nil {
			// Without IPv6 there are none.
			if family == "-4" {
				return err
			}
			continue
		}
		for line := range strings.Lines(string(out)) {
			f := strings.Fields(line)
			if len(f) == 0 {
				continue
			}
			n, err := ParsePrefix(f[0])
			if err != nil {
				continue
			}
			if want[n] {
				delete(want, n)
			} else if _, err := run(ctx, "ip", family, "route", "del", n.String(), "dev", d.name, "proto", routeProto, "metric", routeMetric); err != nil {
				failed.add(n, "removing the route failed: "+lastPart(err))
			}
		}
	}
	for _, n := range nets {
		n = n.Masked()
		if !want[n] {
			continue
		}
		delete(want, n)
		family := "-6"
		if n.Addr().Is4() {
			family = "-4"
		}
		if _, err := run(ctx, "ip", family, "route", "add", n.String(), "dev", d.name, "proto", routeProto, "metric", routeMetric); err != nil {
			failed.add(n, lastPart(err))
		}
	}
	return failed.err()
}

// lastPart is what a command said, without the command.
func lastPart(err error) string {
	s := err.Error()
	if i := strings.Index(s, "exit status "); i >= 0 {
		if _, said, ok := strings.Cut(s[i:], ": "); ok {
			return said
		}
	}
	return s
}

func (d *cliDevice) Marked(ctx context.Context) ([]string, error) {
	if !d.manage {
		return nil, nil
	}
	out, err := run(ctx, "ip", "link", "show")
	if err != nil {
		return nil, err
	}
	var names []string
	name := ""
	for line := range strings.Lines(string(out)) {
		if !strings.HasPrefix(line, " ") { // 7: wg0: <…, or 7: wg0@if3: <…
			if f := strings.Fields(line); len(f) > 1 {
				name, _, _ = strings.Cut(strings.TrimSuffix(f[1], ":"), "@")
			}
		} else if strings.TrimSpace(line) == "alias "+ownerMark && name != d.name && !d.noPeers(ctx, name) {
			names = append(names, name)
		}
	}
	return names, nil
}

// noPeers reports whether the interface name is known to have no peers.
func (d *cliDevice) noPeers(ctx context.Context, name string) bool {
	for _, tool := range []string{"wg", "awg"} {
		if out, err := run(ctx, tool, "show", name, "peers"); err == nil {
			return len(bytes.Fields(out)) == 0
		}
	}
	return false
}

// Tunnelled reports whether the host sends what is for a to the WireGuard
// interface name, or to the one with the key publicKey, if there is any.
func Tunnelled(ctx context.Context, a netip.Addr, name, publicKey string) bool {
	out, err := run(ctx, "ip", "route", "get", a.String())
	if err != nil {
		return false
	}
	_, dev, ok := strings.Cut(string(out), " dev ")
	if f := strings.Fields(dev); !ok || len(f) == 0 {
		return false
	} else if dev = f[0]; dev == name {
		return true
	}
	if !ValidKey(publicKey) {
		return false
	}
	for _, tool := range []string{"wg", "awg"} {
		if out, err := run(ctx, tool, "show", dev, "public-key"); err == nil && strings.TrimSpace(string(out)) == publicKey {
			return true
		}
	}
	return false
}

// HostNetworks returns the networks of the host's interfaces but name, and
// but a WireGuard interface with the key publicKey, if that is one.
func HostNetworks(name, publicKey string) ([]netip.Prefix, error) {
	skip := map[string]bool{name: true}
	if ValidKey(publicKey) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, tool := range []string{"wg", "awg"} {
			out, _ := run(ctx, tool, "show", "all", "public-key")
			for line := range strings.Lines(string(out)) {
				if f := strings.Fields(line); len(f) == 2 && f[1] == publicKey {
					skip[f[0]] = true
				}
			}
		}
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, i := range ifs {
		if skip[i.Name] {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			if p, err := ParsePrefix(a.String()); err == nil {
				out = append(out, p.Masked())
			}
		}
	}
	return out, nil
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
	if err := d.removeKeyFiles(); err != nil {
		return err
	}
	f, err := os.CreateTemp(d.runDir, keyFiles)
	if err != nil {
		return err
	}
	path := f.Name()
	defer func() {
		if err := removeKeyFile(path); err != nil {
			d.log.Warn("removing a file with the server's private key failed", "file", path, "err", err)
		}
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

// keyFiles is the pattern of the names of the files that Sync makes, with the
// private key of the server and the preshared keys.
const keyFiles = "wg-*.conf"

// removeKeyFiles removes the files that a process left that was killed during
// a Sync.
func (d *cliDevice) removeKeyFiles() error {
	left, err := os.ReadDir(d.runDir)
	if err != nil {
		return err
	}
	for _, f := range left {
		if is, _ := path.Match(keyFiles, f.Name()); !is {
			continue
		}
		if err := removeKeyFile(filepath.Join(d.runDir, f.Name())); err != nil {
			return fmt.Errorf("wg: removing a file with the server's private key: %w", err)
		}
	}
	return nil
}

// removeKeyFile overwrites the file, as far as that is possible, and removes
// it.
func removeKeyFile(path string) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() {
		if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
			_, _ = f.Write(make([]byte, fi.Size()))
			_ = f.Sync()
			f.Close()
		}
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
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
	_, err := d.clearPeers(ctx)
	return err
}

// clearPeers is ClearPeers, and returns how many there were (d.mu held).
func (d *cliDevice) clearPeers(ctx context.Context) (int, error) {
	out, err := run(ctx, d.tool, "show", d.name, "peers")
	if err != nil {
		if _, lerr := run(ctx, "ip", "link", "show", "dev", d.name); noDevice(lerr) {
			return 0, nil
		}
		return 0, err
	}
	keys := strings.Fields(string(out))
	return len(keys), d.removePeers(ctx, keys)
}

func (d *cliDevice) RemovePeers(ctx context.Context, keys []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.removePeers(ctx, keys)
}

// removePeers removes the peers with these keys, many at once: a worker
// that stops has little time.
func (d *cliDevice) removePeers(ctx context.Context, keys []string) error {
	for some := range slices.Chunk(keys, 250) {
		args := []string{"set", d.name}
		for _, key := range some {
			if !ValidKey(key) {
				return fmt.Errorf("wg: unexpected peer key %q", key)
			}
			args = append(args, "peer", key, "remove")
		}
		if _, err := run(ctx, d.tool, args...); err != nil {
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
			if by, _ := claimedBy(name); by != "" {
				if out, err := run(ctx, tool, "show", name, "peers"); err == nil && len(bytes.TrimSpace(out)) == 0 {
					continue // that one serves nobody, as this one may
				}
				// A copy of this server, or this one is the copy.
				return removed, &ForeignError{Interface: name, PublicKey: key, Process: by, Elsewhere: true}
			}
			old := &cliDevice{name: name, tool: tool, manage: d.manage}
			if err := old.Down(ctx); err != nil || !d.manage {
				if n, err := old.clearPeers(ctx); err != nil {
					return removed, err
				} else if n == 0 {
					continue // it stays, without clients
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

func (m *mockDevice) Name() string { return m.name }
func (m *mockDevice) Kind() string { return "mock" }
func (m *mockDevice) Check(context.Context, string) (Presence, error) {
	return Present, nil
}
func (m *mockDevice) Claim() error                                  { return nil }
func (m *mockDevice) Up(context.Context, []netip.Prefix, int) error { return nil }
func (m *mockDevice) Route(context.Context, []netip.Prefix) error   { return nil }
func (m *mockDevice) Down(ctx context.Context) error                { return m.ClearPeers(ctx) }

func (m *mockDevice) ClearPeers(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.peers = map[string]*PeerStat{}
	return nil
}

func (m *mockDevice) RemoveOthers(context.Context, string) ([]string, error) { return nil, nil }
func (m *mockDevice) Marked(context.Context) ([]string, error)               { return nil, nil }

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
