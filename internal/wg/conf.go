package wg

import (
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
		if hs[i] != 0 && hs[i] < 5 {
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

func (a Amnezia) write(b *strings.Builder) {
	if !a.Enabled() {
		return
	}
	fmt.Fprintf(b, "Jc = %d\nJmin = %d\nJmax = %d\nS1 = %d\nS2 = %d\n", a.Jc, a.Jmin, a.Jmax, a.S1, a.S2)
	fmt.Fprintf(b, "H1 = %d\nH2 = %d\nH3 = %d\nH4 = %d\n", a.H1, a.H2, a.H3, a.H4)
}

// ServerPeer is a peer as seen by the server.
type ServerPeer struct {
	PublicKey    string
	PresharedKey string
	AllowedIPs   []netip.Prefix
}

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
		if p.PresharedKey != "" {
			fmt.Fprintf(&b, "PresharedKey = %s\n", p.PresharedKey)
		}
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

// Render produces the wg-quick configuration text.
func (c ClientConfig) Render() string {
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
	if c.Amnezia != nil {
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
	return b.String()
}

// FormatEndpoint joins a host and port, bracketing IPv6 literals.
func FormatEndpoint(host string, port int) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	// host may already contain a port
	if h, p, err := net.SplitHostPort(host); err == nil {
		if _, err := strconv.Atoi(p); err == nil {
			return net.JoinHostPort(h, p)
		}
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
}

// ValidDNS reports whether s is an IP address or a DNS search domain.
func ValidDNS(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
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
