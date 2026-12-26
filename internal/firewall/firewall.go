// Package firewall programs NAT, forwarding and per-client filtering rules
// for the WireGuard interface with iptables or nftables.
//
// Both backends own their objects exclusively (iptables: WGSUI-* chains plus
// jump rules; nftables: the "inet wgsimpleui" table) and replace
// them atomically on every change, so they never edit rules they did not
// create. Every value written into a rule set is a typed, validated value
// (netip prefixes, validated interface names, integers); no free-form user
// text is ever interpolated.
package firewall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// Backend names.
const (
	BackendAuto     = "auto"
	BackendIPTables = "iptables"
	BackendNFTables = "nftables"
	BackendNone     = "none"
)

// Rule is an allowed destination for a filtered client.
type Rule struct {
	Dest     netip.Prefix
	Proto    string // "", "tcp", "udp" or "icmp"
	PortFrom int    // 0 = any port
	PortTo   int
}

// String renders the rule in its canonical user-facing form.
func (r Rule) String() string {
	s := r.Dest.Masked().String()
	if r.Proto != "" {
		s += " " + r.Proto
	}
	if r.PortFrom > 0 {
		s += " " + strconv.Itoa(r.PortFrom)
		if r.PortTo > r.PortFrom {
			s += "-" + strconv.Itoa(r.PortTo)
		}
	}
	return s
}

// ParseRule parses "CIDR [tcp|udp|icmp] [port|from-to]".
func ParseRule(s string) (Rule, error) {
	f := strings.Fields(strings.ToLower(s))
	if len(f) == 0 || len(f) > 3 {
		return Rule{}, fmt.Errorf("invalid rule %q: expected \"CIDR [tcp|udp|icmp] [port[-port]]\"", s)
	}
	var r Rule
	p, err := parsePrefix(f[0])
	if err != nil {
		return Rule{}, fmt.Errorf("invalid rule %q: %v", s, err)
	}
	r.Dest = p.Masked()
	if len(f) >= 2 {
		switch f[1] {
		case "tcp", "udp", "icmp":
			r.Proto = f[1]
		case "any", "all":
		default:
			return Rule{}, fmt.Errorf("invalid rule %q: protocol must be tcp, udp or icmp", s)
		}
	}
	if len(f) == 3 {
		if r.Proto != "tcp" && r.Proto != "udp" {
			return Rule{}, fmt.Errorf("invalid rule %q: ports require tcp or udp", s)
		}
		from, to, ok := strings.Cut(f[2], "-")
		a, err1 := strconv.Atoi(from)
		b := a
		var err2 error
		if ok {
			b, err2 = strconv.Atoi(to)
		}
		if err1 != nil || err2 != nil || a < 1 || a > 65535 || b < a || b > 65535 {
			return Rule{}, fmt.Errorf("invalid rule %q: bad port", s)
		}
		r.PortFrom, r.PortTo = a, b
		if b == a {
			r.PortTo = 0
		}
	}
	return r, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
		}
		if p.Addr().Is4In6() {
			// An IPv4 network written as IPv6 (::ffff:a.b.c.d/n) is
			// one only from n = 96 on, and is the IPv4 /(n-96).
			if p.Bits() < 96 {
				return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid address %q", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Client is the firewall view of an enabled WireGuard client.
type Client struct {
	ID      string         // hex identifier, used in rule comments
	Sources []netip.Prefix // client tunnel addresses and routed networks
	Filter  bool           // restrict to Within
	// Within are lists of destinations: a filtered client reaches what
	// every one of them allows, and nothing when there is none.
	Within [][]Rule
	// HostDNS are server addresses the client uses as DNS resolvers; a
	// filtered client may always reach them on port 53.
	HostDNS []netip.Addr
}

// Equal reports whether c and o produce the same rules.
func (c Client) Equal(o Client) bool {
	return c.ID == o.ID && c.Filter == o.Filter && slices.Equal(c.Sources, o.Sources) &&
		slices.EqualFunc(c.Within, o.Within, func(a, b []Rule) bool { return slices.Equal(a, b) }) && slices.Equal(c.HostDNS, o.HostDNS)
}

// Spec is the complete desired firewall state.
type Spec struct {
	Interface       string
	ListenPort      int
	Networks        []netip.Prefix // server networks (masqueraded)
	NAT             bool
	WANInterface    string // optional: restrict masquerade to this interface
	ClientIsolation bool   // block client-to-client traffic
	OpenListenPort  bool   // accept the WireGuard UDP port on INPUT
	Clients         []Client
	// anywhere: the kernel cannot tell by which interface a sender is reached.
	anywhere bool
}

// natPorts says which source port what clients send by UDP may get outside.
type natPorts struct {
	from, to int // the ports that clients send from
	min, max int // the ports that they get
}

// natPorts returns the ports for what clients send by UDP, so that nothing
// leaves from the port that WireGuard listens on. The kernel would take what a
// client sent from there to the public address of another for an earlier part
// of the same connection: that one could no longer connect. Other ports are
// kept where that is possible, as they are without a rule.
func (s *Spec) natPorts() []natPorts {
	const first, last, few = 1024, 65535, 1024
	port := s.ListenPort
	switch {
	case port == 0:
		return nil
	case port < first: // the kernel keeps to ports below 1024 for those below
		return []natPorts{{0, first - 1, first, last}}
	case port-first < few:
		return []natPorts{{first, last, port + 1, last}}
	case last-port < few:
		return []natPorts{{first, last, first, port - 1}}
	case port-first > last-port:
		return []natPorts{{first, port, first, port - 1}, {port + 1, last, port + 1, last}}
	default:
		return []natPorts{{first, port - 1, first, port - 1}, {port, last, port + 1, last}}
	}
}

// AsAnywhere returns s for a kernel that cannot tell by which interface a
// sender is reached, if that is so.
func (s *Spec) AsAnywhere(is bool) *Spec {
	out := *s
	out.anywhere = is
	return &out
}

var (
	ifaceRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
	idRe    = regexp.MustCompile(`^[a-f0-9]{1,64}$`)
)

// NeedsFiltering reports whether s relies on a firewall to restrict clients.
func (s *Spec) NeedsFiltering() bool {
	return s.ClientIsolation || slices.ContainsFunc(s.Clients, func(c Client) bool { return c.Filter })
}

// dnsRules returns DNS (udp and tcp port 53) rules for resolvers on the
// server, for one address family.
func dnsRules(resolvers []netip.Addr, v6 bool) []Rule {
	var out []Rule
	for _, a := range resolvers {
		if !a.IsValid() || a.Zone() != "" || a.Is6() != v6 {
			continue
		}
		p := netip.PrefixFrom(a, a.BitLen())
		out = append(out, Rule{Dest: p, Proto: "udp", PortFrom: 53, PortTo: 53}, Rule{Dest: p, Proto: "tcp", PortFrom: 53, PortTo: 53})
	}
	return out
}

// HasIPv6 reports whether the server has an IPv6 network.
func (s *Spec) HasIPv6() bool {
	_, v6 := split(s.Networks)
	return len(v6) > 0
}

// HasIPv6 reports whether the client has an IPv6 address or network.
func (c Client) HasIPv6() bool {
	_, v6 := split(c.Sources)
	return len(v6) > 0
}

// RestrictsIPv6 reports whether rules restrict what the client c, one of s,
// sends from an IPv6 network.
func (s *Spec) RestrictsIPv6(c Client) bool {
	return c.HasIPv6() && (c.Filter || s.ClientIsolation)
}

// needsIPv6 reports whether the rules for IPv6 have to hold: many hosts have
// no IPv6, and clients may have a network of it all the same.
func (s *Spec) needsIPv6() bool {
	return s.HasIPv6() || slices.ContainsFunc(s.Clients, s.RestrictsIPv6)
}

// Validate ensures every value is safe to place in a rule set.
func (s *Spec) Validate() error {
	if !ifaceRe.MatchString(s.Interface) {
		return errors.New("firewall: invalid interface name")
	}
	if s.WANInterface != "" && !ifaceRe.MatchString(s.WANInterface) {
		return errors.New("firewall: invalid WAN interface name")
	}
	if s.ListenPort < 0 || s.ListenPort > 65535 {
		return errors.New("firewall: invalid listen port")
	}
	for _, c := range s.Clients {
		if !idRe.MatchString(c.ID) {
			return errors.New("firewall: invalid client id")
		}
		for _, list := range c.Within {
			for _, r := range list {
				switch r.Proto {
				case "", "tcp", "udp", "icmp":
				default:
					return errors.New("firewall: invalid protocol")
				}
				if r.PortFrom < 0 || r.PortFrom > 65535 || r.PortTo < 0 || r.PortTo > 65535 {
					return errors.New("firewall: invalid port")
				}
			}
		}
	}
	return nil
}

// ErrIPv6 is returned when only the rules for IPv6 could not be applied, as
// on a host without it. Those for IPv4 are the new ones.
var ErrIPv6 = errors.New("firewall: the rules for IPv6 could not be applied")

// marks are the marks of the rules that may be in force: every rule set has
// one of its own, which tells it from an earlier one that the host saved
// and loads again.
type marks []string

// markOf returns the mark of a rule set, given without it.
func markOf(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = io.WriteString(h, p)
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// applying adds the mark of rules about to be applied. If that fails, those
// of before may be in force, or part of the new ones.
func (m *marks) applying(mark string) {
	if !slices.Contains(*m, mark) {
		*m = append(*m, mark)
	}
}

// applied records that the rules with this mark, and no others, hold.
func (m *marks) applied(mark string) { *m = marks{mark} }

// in reports whether one of the marks is in out, each after prefix.
func (m marks) in(out, prefix string) bool {
	return slices.ContainsFunc(m, func(mark string) bool { return strings.Contains(out, prefix+mark) })
}

// Backend applies a Spec.
type Backend interface {
	Name() string
	Apply(ctx context.Context, s *Spec) error
	// InPlace reports whether the rules for s, which were applied, are
	// still there, for IPv4 and for IPv6: something else on the host may
	// have removed them, or loaded a copy of earlier ones.
	InPlace(ctx context.Context, s *Spec) (v4, v6 bool)
	// Present reports whether the host has any rules of this backend, or an
	// error when that cannot be told.
	Present(ctx context.Context) (bool, error)
	// Cleanup removes them.
	Cleanup(ctx context.Context) error
	// ApplyLimits makes l the speed limits and returns their marks, and
	// LimitsInPlace reports whether those with these marks are still there.
	ApplyLimits(ctx context.Context, l *Limits) (marks []string, err error)
	LimitsInPlace(ctx context.Context, marks []string) bool
}

// Runner executes a command with optional stdin. It is replaceable in tests.
type Runner func(ctx context.Context, stdin string, name string, args ...string) (string, error)

// commandTimeout is how long a command may take. One that waits, for example
// for the lock that another program holds, would hold up the disconnection
// of clients whose time is over: the change fails instead.
const commandTimeout = 30 * time.Second

// tidyTimeout is how long removing rules that are not used any more may take
// in all, or more after many were loaded (see timeLimit).
const tidyTimeout = 10 * time.Second

// ExecRunner runs commands directly (never through a shell).
func ExecRunner(ctx context.Context, stdin, name string, args ...string) (string, error) {
	return runFor(ctx, timeLimit(len(stdin)), stdin, name, args...)
}

// timeLimit is how long a command with size bytes of input may take: the
// rules of a thousand clients can take more than a minute to load, and would
// never be if they had the time of any other command. Changes that come
// meanwhile wait for it, so there is an end.
func timeLimit(size int) time.Duration {
	const perKiB, most = 30 * time.Second / 1024, 2 * time.Minute
	return min(commandTimeout+time.Duration(size>>10)*perKiB, most)
}

// maxSaid is how much of what a tool prints is in the error of a command.
const maxSaid = 4 << 10

func runFor(ctx context.Context, limit time.Duration, stdin, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = secure.CommandEnv()
	cmd.WaitDelay = time.Second // what it started may keep the output open
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil && ctx.Err() != nil {
		return string(out), fmt.Errorf("%s did not finish: %w", name, ctx.Err())
	}
	if err != nil {
		// A tool can repeat much of its input, and the error is logged and
		// sent to the main server.
		said := strings.TrimSpace(string(out))
		if len(said) > maxSaid {
			said = strings.ToValidUTF8(said[:maxSaid], "") + " …"
		}
		return string(out), fmt.Errorf("%s: %w: %s", name, err, said)
	}
	return string(out), nil
}

// Detect resolves "auto" to a concrete backend: nftables when the nft tool
// works, otherwise iptables when available, otherwise none.
func Detect(ctx context.Context, run Runner) string {
	if _, err := exec.LookPath("nft"); err == nil {
		// Checked, not done; listing something would read every rule.
		if _, err := run(ctx, "", "nft", "-c", "add", "table", "inet", nftTable); err == nil {
			return BackendNFTables
		}
	}
	if _, err := exec.LookPath("iptables"); err == nil {
		if _, err := run(ctx, "", "iptables", "-w", "-S", "FORWARD"); err == nil {
			return BackendIPTables
		}
	}
	return BackendNone
}

// New returns the backend with the given (concrete) name.
func New(name string, run Runner) (Backend, error) {
	switch name {
	case BackendIPTables:
		return &IPTables{run: run}, nil
	case BackendNFTables:
		return &NFTables{run: run}, nil
	case BackendNone:
		return noneBackend{}, nil
	}
	return nil, fmt.Errorf("firewall: unknown backend %q", name)
}

type noneBackend struct{}

func (noneBackend) Name() string                                 { return BackendNone }
func (noneBackend) Apply(context.Context, *Spec) error           { return nil }
func (noneBackend) InPlace(context.Context, *Spec) (v4, v6 bool) { return true, true }
func (noneBackend) Present(context.Context) (bool, error)        { return false, nil }
func (noneBackend) Cleanup(context.Context) error                { return nil }

// Manager owns the active backend and allows switching at runtime.
type Manager struct {
	mu      sync.Mutex
	run     Runner
	log     *slog.Logger
	backend Backend
	setting string // configured value (may be auto)
	spec    *Spec  // applied last, for IPv4 at least (see noIPv6)
	// noIPv6 is whether no rules for IPv6 are in force that anyone relies
	// on: those of spec could not be applied, and those of before are gone.
	noIPv6 bool
	// alone is whether the host has no rules of the other backends. If they
	// could not be removed in time, it is not tried again before tidyAt.
	alone  bool
	tidyAt time.Time
	limits limitState
	// toldOrigin is whether it was logged that the backend cannot tell where
	// packets come from.
	toldOrigin bool
	// shown is what Status returns, without waiting for a command, and
	// shownLimits what LimitsErr does.
	shown       atomic.Pointer[status]
	shownLimits atomic.Pointer[error]
}

type status struct {
	backend string
	err     error
}

// result records how applying rules ended, for Status, and returns err
// (m.mu held).
func (m *Manager) result(err error) error {
	if m.backend != nil {
		m.shown.Store(&status{m.backend.Name(), err})
	}
	return err
}

// NewManager creates a manager using run to execute commands.
func NewManager(run Runner, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Manager{run: run, log: log}
}

// ErrNoBackend is returned when the spec needs filtering (per-client rules
// or client isolation) but no firewall backend is active.
var ErrNoBackend = errors.New("firewall: client filtering or isolation is enabled but no firewall backend is active")

// Apply programs s using the backend named by setting (auto/iptables/
// nftables/none). It fails closed: when the backend changes, the new one is
// applied first and the rules of the others, also those of an earlier run,
// are removed only after that succeeded, so a failed switch leaves the
// previous rules in place.
func (m *Manager) Apply(ctx context.Context, setting string, s *Spec) error {
	if err := s.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	name := setting
	if name == BackendAuto || name == "" {
		name = Detect(ctx, m.run)
		if name == BackendNone && m.backend != nil {
			name = m.backend.Name() // it worked before, and says itself what is wrong
		}
	}
	b := m.backend
	if b == nil || b.Name() != name {
		nb, err := New(name, m.run)
		if err != nil {
			return m.result(err)
		}
		b = nb
	}
	if b.Name() == BackendNone && s.NeedsFiltering() {
		return m.result(ErrNoBackend)
	}
	return m.apply(ctx, b, setting, s)
}

// apply applies s with b (m.mu held). The rules that are in force after it
// are recorded also when those for IPv6 failed: those for IPv4 are the new
// ones then, and it is them that have to stay in place.
func (m *Manager) apply(ctx context.Context, b Backend, setting string, s *Spec) error {
	changed := m.backend == nil || m.backend.Name() != b.Name()
	err := b.Apply(ctx, s)
	if err != nil {
		// It may have got as far as one address family.
		m.alone = false
		if !errors.Is(err, ErrIPv6) {
			return m.result(err)
		}
	}
	if changed {
		m.alone, m.tidyAt = false, time.Time{}
		m.log.Info("firewall backend selected", "setting", setting, "backend", b.Name())
	}
	m.backend, m.setting, m.spec = b, setting, s
	if err != nil {
		check, cancel := context.WithTimeout(ctx, checkTimeout)
		defer cancel()
		_, v6 := b.InPlace(check, s)
		m.noIPv6 = !v6
		// Those of another backend stay for now: they still restrict IPv6.
		return m.result(err)
	}
	m.noIPv6 = false
	if l, ok := b.(interface{ lacksOrigin() bool }); !ok || !l.lacksOrigin() {
		m.toldOrigin = false
	} else if !m.toldOrigin {
		m.toldOrigin = true
		m.log.Warn("the firewall of this kernel cannot tell by which interface the sender of a packet is reached (nftables: fib, iptables: rpfilter): who can send packets to this server from a network next to it with a forged sender could make connections for clients that their rules do not allow; load the modules nft_fib_inet, or ipt_rpfilter and ip6t_rpfilter, or set net.ipv4.conf.all.rp_filter to 1", "backend", b.Name())
	}
	if !m.alone && !time.Now().Before(m.tidyAt) {
		m.alone = m.removeOthers(ctx, b.Name())
	}
	return m.result(nil)
}

// tidyInterval is how long after the rules of another backend could not be
// looked for, or removed in time, it is tried again: every change waits for
// it.
const tidyInterval = 5 * time.Minute

// removeOthers removes the rules of every backend but the one named, and
// reports whether there are none left. Those that stay are no danger, but
// they may keep clients from what they may reach.
func (m *Manager) removeOthers(ctx context.Context, name string) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*commandTimeout)
	defer cancel()
	clean := true
	for _, other := range []Backend{&IPTables{run: m.run}, &NFTables{run: m.run}} {
		if other.Name() == name {
			continue
		}
		there, err := other.Present(ctx)
		if err != nil {
			// Its tools may not work on this host at all: that is said once.
			level := slog.LevelWarn
			if !m.tidyAt.IsZero() {
				level = slog.LevelDebug
			}
			m.log.Log(ctx, level, "cannot tell whether there are rules of another firewall backend", "backend", other.Name(), "err", err)
			clean, m.tidyAt = false, time.Now().Add(tidyInterval)
			continue
		}
		if !there {
			continue
		}
		err = other.Cleanup(ctx)
		if err == nil {
			there, err = other.Present(ctx)
		}
		if err != nil || there {
			m.log.Warn("removing the rules of another firewall backend failed", "backend", other.Name(), "err", err)
			clean = false
			if errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
				m.tidyAt = time.Now().Add(tidyInterval)
			}
			continue
		}
		m.log.Info("removed the rules of another firewall backend", "backend", other.Name())
	}
	return clean
}

// checkTimeout is how long looking for the rules may take.
const checkTimeout = 10 * time.Second

// Gone reports whether something else on the host, such as a firewall that
// was loaded again, has removed the rules that were applied last or put
// earlier ones, which it had saved, in their place, for IPv4 and for IPv6.
// Rules for IPv6 that could not be applied are not gone: see NoIPv6.
func (m *Manager) Gone(ctx context.Context) (v4, v6 bool) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.backend == nil {
		return false, false
	}
	in4, in6 := m.backend.InPlace(ctx, m.spec)
	if ctx.Err() != nil {
		return false, false // not known
	}
	return !in4, !in6 && !m.noIPv6
}

// NoIPv6 reports whether the rules for IPv6 could not be applied and those
// of before are not there either.
func (m *Manager) NoIPv6() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.noIPv6
}

// Restore applies the rules again that were applied last.
func (m *Manager) Restore(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.backend == nil {
		return nil
	}
	return m.apply(ctx, m.backend, m.setting, m.spec)
}

// Cleanup removes all rules created by the active backend.
func (m *Manager) Cleanup(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.backend == nil {
		return nil
	}
	if m.limits.last != nil {
		_, _ = m.backend.ApplyLimits(ctx, &Limits{Interface: m.limits.last.Interface})
		m.limits = limitState{}
	}
	return m.backend.Cleanup(ctx)
}

// Status returns the active backend name and the last apply error.
func (m *Manager) Status() (string, error) {
	if s := m.shown.Load(); s != nil {
		return s.backend, s.err
	}
	return "", nil
}

func split(ps []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range ps {
		if p.Addr().Is4() {
			v4 = append(v4, p.Masked())
		} else {
			v6 = append(v6, p.Masked())
		}
	}
	return
}
