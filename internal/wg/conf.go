package wg

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Amnezia holds AmneziaWG obfuscation parameters. Zero values mean
// "not set" (plain WireGuard compatible).
type Amnezia struct {
	Jc, Jmin, Jmax int
	S1, S2         int
	H1, H2, H3, H4 uint32
}

// Enabled reports whether any obfuscation parameter is set.
func (a Amnezia) Enabled() bool {
	return a.Jc != 0 || a.Jmin != 0 || a.Jmax != 0 || a.S1 != 0 || a.S2 != 0 || a.H1 != 0 || a.H2 != 0 || a.H3 != 0 || a.H4 != 0
}

// Validate checks parameter ranges documented by AmneziaWG.
func (a Amnezia) Validate() error {
	if !a.Enabled() {
		return nil
	}
	switch {
	case a.Jc < 0 || a.Jc > 128:
		return fmt.Errorf("Jc must be between 0 and 128")
	case a.Jmin < 0 || a.Jmax > 1280 || a.Jmin > a.Jmax:
		return fmt.Errorf("Jmin/Jmax must satisfy 0 <= Jmin <= Jmax <= 1280")
	case a.S1 < 0 || a.S1 > 1132 || a.S2 < 0 || a.S2 > 1188:
		return fmt.Errorf("S1 must be 0-1132 and S2 0-1188")
	case a.S1+56 == a.S2:
		return fmt.Errorf("S1 + 56 must not equal S2")
	}
	hs := []uint32{a.H1, a.H2, a.H3, a.H4}
	for i := range hs {
		if hs[i] != 0 && hs[i] < 5 && hs[i] != uint32(i+1) { // 1-4 are WireGuard's own
			return fmt.Errorf("H1-H4 must be >= 5")
		}
		for j := i + 1; j < len(hs); j++ {
			if hs[i] != 0 && hs[i] == hs[j] {
				return fmt.Errorf("H1-H4 must be unique")
			}
		}
	}
	return nil
}

// Plain returns a with the headers that are those of WireGuard as not set,
// which is the same: versions before 0.14.5 refuse them.
func (a Amnezia) Plain() Amnezia {
	for i, h := range []*uint32{&a.H1, &a.H2, &a.H3, &a.H4} {
		if *h == uint32(i+1) {
			*h = 0
		}
	}
	return a
}

// write writes all parameters, those not set as in plain WireGuard: a device
// keeps what is left out, and refuses headers that are the same.
func (a Amnezia) write(b *strings.Builder) {
	fmt.Fprintf(b, "Jc = %d\nJmin = %d\nJmax = %d\nS1 = %d\nS2 = %d\n", a.Jc, a.Jmin, a.Jmax, a.S1, a.S2)
	fmt.Fprintf(b, "H1 = %d\nH2 = %d\nH3 = %d\nH4 = %d\n", cmp.Or(a.H1, 1), cmp.Or(a.H2, 2), cmp.Or(a.H3, 3), cmp.Or(a.H4, 4))
}

// ServerPeer is a peer as seen by the server.
type ServerPeer struct {
	PublicKey    string
	PresharedKey string
	AllowedIPs   []netip.Prefix
}

// noPresharedKey is how a configuration says that a peer has none.
var noPresharedKey = strings.Repeat("A", 43) + "="

// DeviceConfig is the `wg setconf`/`wg syncconf` configuration of the
// server interface (no wg-quick extensions such as Address or DNS).
type DeviceConfig struct {
	PrivateKey string
	ListenPort int
	Amnezia    *Amnezia
	Peers      []ServerPeer
}

// Render produces the configuration file. All inputs are validated values
// (keys are checked with ValidKey, prefixes are typed), so no free-form text
// reaches the file.
func (d DeviceConfig) Render() ([]byte, error) {
	if !ValidKey(d.PrivateKey) {
		return nil, ErrInvalidKey
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", d.PrivateKey)
	if d.ListenPort > 0 {
		fmt.Fprintf(&b, "ListenPort = %d\n", d.ListenPort)
	}
	if d.Amnezia != nil {
		d.Amnezia.write(&b)
	}
	for _, p := range d.Peers {
		if !ValidKey(p.PublicKey) || (p.PresharedKey != "" && !ValidKey(p.PresharedKey)) {
			return nil, ErrInvalidKey
		}
		b.WriteString("\n[Peer]\n")
		fmt.Fprintf(&b, "PublicKey = %s\n", p.PublicKey)
		// Without the line, syncconf keeps a key that the peer has.
		fmt.Fprintf(&b, "PresharedKey = %s\n", cmp.Or(p.PresharedKey, noPresharedKey))
		if len(p.AllowedIPs) > 0 {
			fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(MaskedStrings(p.AllowedIPs), ", "))
		}
	}
	return []byte(b.String()), nil
}

// ClientConfig is a wg-quick configuration for a device.
type ClientConfig struct {
	PrivateKey          string // empty renders a placeholder (device-held key template)
	Addresses           []netip.Prefix
	DNS                 []string
	MTU                 int
	Amnezia             *Amnezia
	ServerPublicKey     string
	PresharedKey        string
	AllowedIPs          []netip.Prefix
	Endpoint            string
	PersistentKeepalive int
}

// PrivateKeyPlaceholder is written into templates for device-held keys.
const PrivateKeyPlaceholder = "<insert this device's private key>"

// Render produces the wg-quick configuration text. wg-quick runs PreUp and
// PostUp lines as root on the client device, so every free-form value is
// checked again here: a value that could start a new line or section is
// refused instead of being written.
func (c ClientConfig) Render() (string, error) {
	if err := c.check(); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	pk := c.PrivateKey
	if pk == "" {
		pk = PrivateKeyPlaceholder
	}
	fmt.Fprintf(&b, "PrivateKey = %s\n", pk)
	if len(c.Addresses) > 0 {
		fmt.Fprintf(&b, "Address = %s\n", strings.Join(Strings(c.Addresses), ", "))
	}
	if len(c.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(c.DNS, ", "))
	}
	if c.MTU > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", c.MTU)
	}
	if c.Amnezia != nil && c.Amnezia.Enabled() { // or plain WireGuard
		c.Amnezia.write(&b)
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", c.ServerPublicKey)
	if c.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", c.PresharedKey)
	}
	if len(c.AllowedIPs) > 0 {
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(MaskedStrings(c.AllowedIPs), ", "))
	}
	if c.Endpoint != "" {
		fmt.Fprintf(&b, "Endpoint = %s\n", c.Endpoint)
	}
	if c.PersistentKeepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", c.PersistentKeepalive)
	}
	return b.String(), nil
}

// ErrUnsafeConfig is returned when a value would change the structure of a
// rendered configuration file.
var ErrUnsafeConfig = errors.New("wg: configuration value is not allowed")

func (c ClientConfig) check() error {
	if c.PrivateKey != "" && !ValidKey(c.PrivateKey) {
		return ErrInvalidKey
	}
	if !ValidKey(c.ServerPublicKey) || (c.PresharedKey != "" && !ValidKey(c.PresharedKey)) {
		return ErrInvalidKey
	}
	for _, d := range c.DNS {
		if !ValidDNS(d) {
			return fmt.Errorf("%w: DNS %q", ErrUnsafeConfig, d)
		}
	}
	if c.Endpoint != "" && !ValidEndpoint(c.Endpoint) {
		return fmt.Errorf("%w: endpoint %q", ErrUnsafeConfig, c.Endpoint)
	}
	return nil
}

// FormatEndpoint joins a host and port, bracketing IPv6 literals. host may
// already carry a port, which then wins over port.
func FormatEndpoint(host string, port int) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if h, p, ok := splitEndpoint(host); ok && p != "" {
		return net.JoinHostPort(h, p)
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
}

// WithPort is endpoint, which may name a port already, with port.
func WithPort(endpoint string, port int) string {
	if h, p, ok := splitEndpoint(strings.TrimSpace(endpoint)); ok && p != "" {
		endpoint = h
	}
	return FormatEndpoint(endpoint, port)
}

// HasPort reports whether endpoint names a port.
func HasPort(endpoint string) bool {
	_, p, ok := splitEndpoint(strings.TrimSpace(endpoint))
	return ok && p != ""
}

// ValidEndpoint reports whether s is a hostname, an IPv4 address or a
// bracketed IPv6 address, optionally followed by :port. IPv6 zones are
// refused: they may contain any character, including line breaks.
func ValidEndpoint(s string) bool {
	h, p, ok := splitEndpoint(s)
	if !ok {
		return false
	}
	if p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
			return false
		}
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == ""
	}
	return !strings.HasPrefix(s, "[") && ValidHostname(h)
}

// splitEndpoint splits "host", "host:port", "[v6]" or "[v6]:port". An
// unbracketed value with more than one colon is taken as a bare IPv6 address.
func splitEndpoint(s string) (host, port string, ok bool) {
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end < 0 {
			return "", "", false
		}
		host, rest := s[1:end], s[end+1:]
		if rest == "" {
			return host, "", true
		}
		if !strings.HasPrefix(rest, ":") || rest == ":" {
			return "", "", false
		}
		return host, rest[1:], true
	}
	if strings.Count(s, ":") == 1 {
		h, p, _ := strings.Cut(s, ":")
		return h, p, p != ""
	}
	return s, "", true
}

// ValidDNS reports whether s is an IP address (without an IPv6 zone) or a
// DNS search domain.
func ValidDNS(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == ""
	}
	return ValidHostname(s)
}

// ValidHostname performs a conservative hostname check (RFC 1123).
func ValidHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(s, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
