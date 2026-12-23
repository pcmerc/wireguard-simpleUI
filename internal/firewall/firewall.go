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
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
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

// usesIPv6 reports whether any server network or client source is IPv6.
func (s *Spec) usesIPv6() bool {
	if _, v6 := split(s.Networks); len(v6) > 0 {
		return true
	}
	for _, c := range s.Clients {
		if _, v6 := split(c.Sources); len(v6) > 0 {
			return true
		}
	}
	return false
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

// Backend applies a Spec.
type Backend interface {
	Name() string
	Apply(ctx context.Context, s *Spec) error
	// InPlace reports whether the rules for s, which were applied, are
	// still there: something else on the host may have removed them.
	InPlace(ctx context.Context, s *Spec) bool
	// Present reports whether the host has any rules of this backend.
	Present(ctx context.Context) bool
	// Cleanup removes them.
	Cleanup(ctx context.Context) error
}

// Runner executes a command with optional stdin. It is replaceable in tests.
type Runner func(ctx context.Context, stdin string, name string, args ...string) (string, error)

// ExecRunner runs commands directly (never through a shell).
func ExecRunner(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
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

func (noneBackend) Name() string                        { return BackendNone }
func (noneBackend) Apply(context.Context, *Spec) error  { return nil }
func (noneBackend) InPlace(context.Context, *Spec) bool { return true }
func (noneBackend) Present(context.Context) bool        { return false }
func (noneBackend) Cleanup(context.Context) error       { return nil }

// Manager owns the active backend and allows switching at runtime.
type Manager struct {
	mu      sync.Mutex
	run     Runner
	log     *slog.Logger
	backend Backend
	setting string // configured value (may be auto)
	lastErr error
	spec    *Spec // applied last
	// alone is whether the host has no rules of the other backends.
	alone bool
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
	}
	b := m.backend
	if b == nil || b.Name() != name {
		nb, err := New(name, m.run)
		if err != nil {
			m.lastErr = err
			return err
		}
		b = nb
	}
	if b.Name() == BackendNone && s.NeedsFiltering() {
		m.lastErr = ErrNoBackend
		return m.lastErr
	}
	if err := b.Apply(ctx, s); err != nil {
		// It may have got as far as one address family.
		m.lastErr, m.alone = err, false
		return err
	}
	if m.backend == nil || m.backend.Name() != b.Name() {
		m.alone = false
		m.log.Info("firewall backend selected", "setting", setting, "backend", name)
	}
	if !m.alone {
		m.alone = m.removeOthers(ctx, name)
	}
	m.backend, m.setting, m.spec, m.lastErr = b, setting, s, nil
	return nil
}

// removeOthers removes the rules of every backend but the one named, and
// reports whether there are none left. Those that stay are no danger, but
// they may keep clients from what they may reach.
func (m *Manager) removeOthers(ctx context.Context, name string) bool {
	clean := true
	for _, other := range []Backend{&IPTables{run: m.run}, &NFTables{run: m.run}} {
		if other.Name() == name || !other.Present(ctx) {
			continue
		}
		if err := other.Cleanup(ctx); err != nil || other.Present(ctx) {
			m.log.Warn("removing the rules of another firewall backend failed", "backend", other.Name(), "err", err)
			clean = false
			continue
		}
		m.log.Info("removed the rules of another firewall backend", "backend", other.Name())
	}
	return clean
}

// Gone reports whether something else on the host, such as a firewall that
// was loaded again, has removed the rules that were applied last.
func (m *Manager) Gone(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.backend != nil && !m.backend.InPlace(ctx, m.spec) && ctx.Err() == nil
}

// Restore applies the rules again that were applied last.
func (m *Manager) Restore(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.backend == nil {
		return nil
	}
	m.lastErr = m.backend.Apply(ctx, m.spec)
	return m.lastErr
}

// Cleanup removes all rules created by the active backend.
func (m *Manager) Cleanup(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.backend == nil {
		return nil
	}
	return m.backend.Cleanup(ctx)
}

// Status returns the active backend name and the last apply error.
func (m *Manager) Status() (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.backend == nil {
		return "", nil
	}
	return m.backend.Name(), m.lastErr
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
