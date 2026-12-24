package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
)

// Limits are how fast clients can send and receive: what is faster is
// dropped, which makes the senders slow down. They are apart from the rules
// that restrict clients, in a table (nftables) or chain (iptables) of their
// own: a host whose kernel cannot limit speeds still restricts them, and
// speeds change often, when a client has used up its data.
type Limits struct {
	Interface string
	List      []Limit
}

// Limit is the speed that the clients with the networks in Members have
// together.
type Limit struct {
	ID       string // hexadecimal; tells it from the others
	Shared   bool   // the one of a user; the others are of a client
	Up, Down int    // kbit/s that they send and receive; 0: any
	Members  []netip.Prefix
}

// The speeds that can be set, in kbit/s.
const (
	MinRate = 64
	MaxRate = 10_000_000
)

// ErrNoLimits is returned when there are limits but no backend.
var ErrNoLimits = errors.New("firewall: speed limits are set but no firewall backend is active")

func (l Limit) equal(o Limit) bool {
	return l.ID == o.ID && l.Shared == o.Shared && l.Up == o.Up && l.Down == o.Down && slices.Equal(l.Members, o.Members)
}

// Equal reports whether l and o are the same limits.
func (l *Limits) Equal(o *Limits) bool {
	return l.Interface == o.Interface && slices.EqualFunc(l.List, o.List, Limit.equal)
}

// Validate ensures every value is safe to place in a rule set.
func (l *Limits) Validate() error {
	if !ifaceRe.MatchString(l.Interface) {
		return errors.New("firewall: invalid interface name")
	}
	for _, x := range l.List {
		if err := x.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// Validate ensures every value is safe to place in a rule set.
func (l Limit) Validate() error {
	if !idRe.MatchString(l.ID) {
		return errors.New("firewall: invalid limit id")
	}
	for _, r := range []int{l.Up, l.Down} {
		if r != 0 && (r < MinRate || r > MaxRate) {
			return errors.New("firewall: invalid speed")
		}
	}
	return nil
}

// rate returns kbit/s as bytes per second, and how many bytes can come at
// once. The kernel hands on up to 64 KiB as one packet, which must fit; a
// quarter of a second's worth keeps a TCP connection close to its limit.
func rate(kbit int) (perSecond, burst int64) {
	perSecond = int64(kbit) * 1000 / 8
	return perSecond, max(perSecond/4, 192<<10)
}

const (
	nftLimits = nftTable + "_limits"
	// nftSpeeds is the chain in it: "limits" is a word of nft's own, by which
	// no chain can be listed.
	nftSpeeds = "speeds"
	// iptLimits does not begin with iptPrefix: it is not one of the chains
	// that are replaced with the rules that restrict clients.
	iptLimits = "WGSUILIMIT"
)

// RenderNFTLimits renders the nft script that replaces the table of the
// limits, or removes it when there are none, and returns its mark.
func RenderNFTLimits(l *Limits) (script, mark string) {
	body := func(mark string) string {
		var b strings.Builder
		w := func(indent int, format string, a ...any) {
			b.WriteString(strings.Repeat("\t", indent))
			fmt.Fprintf(&b, format+"\n", a...)
		}
		w(0, "table inet %s", nftLimits)
		w(0, "delete table inet %s", nftLimits)
		if len(l.List) == 0 {
			return b.String()
		}
		w(0, "table inet %s {", nftLimits)
		name := func(x Limit, dir string) string {
			kind := "c"
			if x.Shared {
				kind = "u"
			}
			return dir + "_" + kind + x.ID
		}
		for _, x := range l.List {
			for dir, kbit := range x.directions() {
				bytes, burst := rate(kbit)
				w(1, "limit %s { rate over %d bytes/second burst %d bytes; }", name(x, dir), bytes, burst)
			}
		}
		w(1, "chain %s {", nftSpeeds)
		for _, shared := range []bool{false, true} {
			for _, v6 := range []bool{false, true} {
				fam := "ip"
				if v6 {
					fam = "ip6"
				}
				for _, d := range []struct{ dir, iface, addr string }{{"up", "iifname", "saddr"}, {"down", "oifname", "daddr"}} {
					var elems []string
					for _, x := range l.List {
						if x.Shared != shared || x.kbit(d.dir) == 0 {
							continue
						}
						for _, m := range x.Members {
							if m.Addr().Is6() == v6 {
								elems = append(elems, fmt.Sprintf("%s : %q", m.Masked(), name(x, d.dir)))
							}
						}
					}
					if len(elems) > 0 {
						w(2, "%s %s limit name %s %s map { %s } drop", d.iface, quote(l.Interface), fam, d.addr, strings.Join(elems, ", "))
					}
				}
			}
		}
		w(2, "continue %s%s\"", nftMark, mark)
		w(1, "}")
		for _, hook := range []string{"input", "output", "forward"} {
			// Before the rules that restrict clients, which can end the
			// evaluation of their chain.
			w(1, "chain %s {", hook)
			w(2, "type filter hook %s priority filter - 6; policy accept;", hook)
			w(2, "jump %s", nftSpeeds)
			w(1, "}")
		}
		w(0, "}")
		return b.String()
	}
	mark = markOf(body(""))
	return body(mark), mark
}

func (l Limit) kbit(dir string) int {
	if dir == "up" {
		return l.Up
	}
	return l.Down
}

// directions yields the directions that are limited, with the speed.
func (l Limit) directions() func(yield func(string, int) bool) {
	return func(yield func(string, int) bool) {
		for _, dir := range []string{"up", "down"} {
			if k := l.kbit(dir); k > 0 && !yield(dir, k) {
				return
			}
		}
	}
}

// RenderIPTLimits renders the input for iptables-restore for one address
// family, with the jumps to add, and returns its mark. Rules with one name
// share a speed, but only within the address family.
func RenderIPTLimits(l *Limits, v6 bool, jumps []string) (script, mark string) {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("*mangle")
	w(":%s - [0:0]", iptLimits)
	for _, x := range l.List {
		for dir, kbit := range x.directions() {
			from := "-i " + l.Interface + " -s"
			if dir == "down" {
				from = "-o " + l.Interface + " -d"
			}
			bytes, burst := rate(kbit)
			// It takes no less than a second's worth, by its own rough
			// arithmetic.
			burst = max(burst, bytes+bytes/32+64)
			kind := "c"
			if x.Shared {
				kind = "u"
			}
			for _, m := range x.Members {
				if m.Addr().Is6() != v6 {
					continue
				}
				// The speed is in the name: a limit of that name that is
				// still in use would keep the speed it was made with. Each
				// counts one thing: a table of the usual size for it would
				// take 64 KiB or more.
				w("-A %s %s %s -m hashlimit --hashlimit-above %db/s --hashlimit-burst %db --hashlimit-name wgsui-%s-%s%s-%d --hashlimit-htable-size 1 -j DROP",
					iptLimits, from, m.Masked(), bytes, burst, dir, kind, x.ID, kbit)
			}
		}
	}
	mark = markOf(b.String())
	w("-A %s -m comment --comment wgsui-mark-%s", iptLimits, mark)
	for _, hook := range jumps {
		w("-I %s 1 -j %s", hook, iptLimits)
	}
	w("COMMIT")
	return b.String(), mark
}

var limitHooks = []string{guardForward, guardInput, guardOutput}

// has reports whether l has anything for an address family.
func (l *Limits) has(v6 bool) bool {
	return slices.ContainsFunc(l.List, func(x Limit) bool {
		return (x.Up > 0 || x.Down > 0) && slices.ContainsFunc(x.Members, func(m netip.Prefix) bool { return m.Addr().Is6() == v6 })
	})
}

func (b *NFTables) ApplyLimits(ctx context.Context, l *Limits) (marks []string, err error) {
	script, mark := RenderNFTLimits(l)
	if _, err := b.run(ctx, script, "nft", "-f", "-"); err != nil {
		if len(l.List) == 0 && errors.Is(err, exec.ErrNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("firewall: speed limits: %w", err)
	}
	if len(l.List) == 0 {
		return nil, nil
	}
	return []string{mark}, nil
}

func (b *NFTables) LimitsInPlace(ctx context.Context, marks []string) bool {
	out, err := b.run(ctx, "", "nft", "list", "chain", "inet", nftLimits, nftSpeeds)
	return err == nil && strings.Contains(out, nftMark+marks[0])
}

func (b *IPTables) ApplyLimits(ctx context.Context, l *Limits) (marks []string, err error) {
	for _, f := range []family{fam4, fam6} {
		if !l.has(f.v6) {
			if err := b.removeLimits(ctx, f); err != nil {
				return nil, err
			}
			marks = append(marks, "")
			continue
		}
		var missing []string
		for _, h := range limitHooks {
			if _, err := b.run(ctx, "", f.bin, "-w", "-t", "mangle", "-C", h, "-j", iptLimits); errors.Is(err, context.DeadlineExceeded) {
				return nil, fmt.Errorf("firewall: %w", err)
			} else if err != nil {
				missing = append(missing, h)
			}
		}
		script, mark := RenderIPTLimits(l, f.v6, missing)
		if _, err := b.run(ctx, script, f.restore, "-w", "--noflush"); err != nil {
			return nil, fmt.Errorf("firewall: speed limits: %s: %w", f.restore, err)
		}
		marks = append(marks, mark)
	}
	return marks, nil
}

// removeLimits removes the chain of the limits, if it is there.
func (b *IPTables) removeLimits(ctx context.Context, f family) error {
	if _, err := b.run(ctx, "", f.bin, "-w", "-t", "mangle", "-S", iptLimits); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("firewall: %w", err)
		}
		return nil // it is not there, or there is no table for it
	}
	for _, h := range limitHooks {
		for i := 0; i < 10; i++ {
			if _, err := b.run(ctx, "", f.bin, "-w", "-t", "mangle", "-D", h, "-j", iptLimits); err != nil {
				break
			}
		}
	}
	if _, err := b.run(ctx, "*mangle\n-F "+iptLimits+"\n-X "+iptLimits+"\nCOMMIT\n", f.restore, "-w", "--noflush"); err != nil {
		return fmt.Errorf("firewall: speed limits: %s: %w", f.restore, err)
	}
	return nil
}

func (b *IPTables) LimitsInPlace(ctx context.Context, marks []string) bool {
	for _, f := range []family{fam4, fam6} {
		if marks[f.index()] == "" {
			continue
		}
		for _, h := range limitHooks {
			if _, err := b.run(ctx, "", f.bin, "-w", "-t", "mangle", "-C", h, "-j", iptLimits); err != nil {
				return false
			}
		}
		out, err := b.run(ctx, "", f.bin, "-w", "-t", "mangle", "-S", iptLimits)
		if err != nil || !strings.Contains(out, "wgsui-mark-"+marks[f.index()]) {
			return false
		}
	}
	return true
}

func (noneBackend) ApplyLimits(_ context.Context, l *Limits) ([]string, error) {
	if len(l.List) > 0 {
		return nil, ErrNoLimits
	}
	return nil, nil
}

func (noneBackend) LimitsInPlace(context.Context, []string) bool { return true }

// limitState is what the Manager knows of the limits.
type limitState struct {
	backend string  // that has them; empty: not known, as after a start
	last    *Limits // applied last
	marks   []string
}

// ApplyLimits makes l the speed limits, with the backend that Apply chose.
// They are left alone when they are the ones applied last. How it ended is
// also what LimitsErr returns.
func (m *Manager) ApplyLimits(ctx context.Context, l *Limits) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := l.Validate(); err != nil {
		return m.limitsResult(err)
	}
	if m.backend == nil {
		return nil
	}
	if m.limits.backend == m.backend.Name() && m.limits.last != nil && m.limits.last.Equal(l) {
		return nil
	}
	return m.limitsResult(m.applyLimits(ctx, l))
}

// limitsResult records how applying the limits ended, and returns err. What
// is new is logged (m.mu held).
func (m *Manager) limitsResult(err error) error {
	if was := m.LimitsErr(); err != nil && (was == nil || was.Error() != err.Error()) {
		m.log.Error("applying the speed limits failed; the clients are connected without them", "err", err)
	} else if err == nil && was != nil {
		m.log.Info("the speed limits are applied again")
	}
	m.shownLimits.Store(&err)
	return err
}

// LimitsErr returns why the speed limits do not hold, or nil. It does not
// wait for a command.
func (m *Manager) LimitsErr() error {
	if m == nil {
		return nil
	}
	if err := m.shownLimits.Load(); err != nil {
		return *err
	}
	return nil
}

func (m *Manager) applyLimits(ctx context.Context, l *Limits) error {
	name := m.backend.Name()
	if m.limits.backend != name {
		// Those of the other backends, also of an earlier run, would count
		// the traffic as well.
		for _, other := range []Backend{&IPTables{run: m.run}, &NFTables{run: m.run}} {
			if other.Name() == name {
				continue
			}
			if _, err := other.ApplyLimits(ctx, &Limits{Interface: l.Interface}); err != nil {
				m.log.Debug("cannot remove the speed limits of another firewall backend", "backend", other.Name(), "err", err)
			}
		}
	}
	m.limits = limitState{} // not known until it succeeds
	marks, err := m.backend.ApplyLimits(ctx, l)
	if err != nil {
		return err
	}
	m.limits = limitState{backend: name, last: l, marks: marks}
	return nil
}

// RestoreLimits applies the speed limits again if something else on the host
// removed them, and reports whether it did.
func (m *Manager) RestoreLimits(ctx context.Context) (gone bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.limits.last
	if m.backend == nil || l == nil || len(l.List) == 0 {
		return false, nil
	}
	check, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	if m.backend.LimitsInPlace(check, m.limits.marks) || check.Err() != nil {
		return false, nil
	}
	return true, m.limitsResult(m.applyLimits(ctx, l))
}
