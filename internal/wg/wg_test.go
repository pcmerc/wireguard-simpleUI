package wg

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestKeys(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if !ValidKey(kp.Private) || !ValidKey(kp.Public) {
		t.Fatal("generated keys invalid")
	}
	pub, err := PublicKey(kp.Private)
	if err != nil || pub != kp.Public {
		t.Fatal("public key derivation")
	}
	if !ValidKey(GeneratePresharedKey()) {
		t.Fatal("psk")
	}
	for _, bad := range []string{"", "abc", strings.Repeat("A", 44), kp.Public + "\n", kp.Public[:43] + " ", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="} {
		if ValidKey(bad) {
			t.Errorf("ValidKey(%q) = true", bad)
		}
	}
}

func TestAllocate(t *testing.T) {
	nets, err := ParsePrefixes([]string{"10.0.0.1/30", "fd00::1/126"})
	if err != nil {
		t.Fatal(err)
	}
	used := map[netip.Addr]bool{netip.MustParseAddr("10.0.0.1"): true, netip.MustParseAddr("fd00::1"): true}
	got, err := Allocate(nets, used)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].String() != "10.0.0.2/32" || got[1].String() != "fd00::2/128" {
		t.Fatalf("allocated %v", got)
	}
	used[got[0].Addr()] = true
	used[got[1].Addr()] = true
	// 10.0.0.3 is the broadcast address of a /30: pool exhausted
	if _, err := Allocate(nets[:1], used); err == nil {
		t.Fatal("expected exhaustion (broadcast must be skipped)")
	}
}

func TestPrefixHelpers(t *testing.T) {
	nets, _ := ParsePrefixes([]string{"10.8.0.1/24"})
	if !ContainedIn(netip.MustParsePrefix("10.8.0.5/32"), nets) || ContainedIn(netip.MustParsePrefix("10.9.0.5/32"), nets) || ContainedIn(netip.MustParsePrefix("10.8.0.0/16"), nets) {
		t.Fatal("ContainedIn")
	}
	if _, _, ok := Overlaps([]netip.Prefix{netip.MustParsePrefix("10.8.0.128/25")}, nets); !ok {
		t.Fatal("Overlaps")
	}
	if _, err := ParsePrefixes([]string{"10.8.0.1/33"}); err == nil {
		t.Fatal("invalid prefix accepted")
	}
}

func TestDeviceConfigRender(t *testing.T) {
	srv, _ := GenerateKeyPair()
	peer, _ := GenerateKeyPair()
	d := DeviceConfig{PrivateKey: srv.Private, ListenPort: 51820,
		Peers: []ServerPeer{{PublicKey: peer.Public, PresharedKey: GeneratePresharedKey(), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/32")}}}}
	out, err := d.Render()
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"ListenPort = 51820", "PublicKey = " + peer.Public, "AllowedIPs = 10.8.0.2/32", "PresharedKey = "} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	// Said in words, as syncconf keeps what is left out.
	d.Peers[0].PresharedKey = ""
	d.Amnezia = &Amnezia{}
	out, err = d.Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\nPresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n", "\nJc = 0\nJmin = 0\nJmax = 0\nS1 = 0\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	d.Peers[0].PublicKey = "bad\nPrivateKey = x"
	if _, err := d.Render(); err == nil {
		t.Fatal("invalid peer key must be rejected (config injection)")
	}
}

func TestClientConfigRender(t *testing.T) {
	c := ClientConfig{
		Addresses:       []netip.Prefix{netip.MustParsePrefix("10.8.0.2/32")},
		DNS:             []string{"1.1.1.1"},
		ServerPublicKey: GeneratePresharedKey(),
		AllowedIPs:      []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
		Endpoint:        FormatEndpoint("2001:db8::1", 51820),
		Amnezia:         &Amnezia{Jc: 4, Jmin: 40, Jmax: 70, S1: 10, S2: 20, H1: 5, H2: 6, H3: 7, H4: 8},
	}
	s, err := c.Render()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{PrivateKeyPlaceholder, "Endpoint = [2001:db8::1]:51820", "Jc = 4", "DNS = 1.1.1.1"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	// Headers that are not set are those of WireGuard.
	c.Amnezia = &Amnezia{Jc: 4, Jmin: 40, Jmax: 70, H3: 9}
	if s, err = c.Render(); err != nil || !strings.Contains(s, "\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 9\nH4 = 4\n") {
		t.Errorf("%v\n%s", err, s)
	}
	c.Amnezia = &Amnezia{}
	if s, err = c.Render(); err != nil || strings.Contains(s, "\nJc = ") || strings.Contains(s, "\nH1 = ") {
		t.Errorf("%v\n%s", err, s)
	}
}

func TestAmneziaValidate(t *testing.T) {
	if (Amnezia{}).Validate() != nil {
		t.Fatal("zero value is valid")
	}
	bad := []Amnezia{
		{Jc: 200},
		{Jc: 3, Jmin: 100, Jmax: 50},
		{Jc: 3, S1: 10, S2: 66},
		{Jc: 3, H1: 5, H2: 5},
		{Jc: 3, H1: 2},
	}
	if err := (Amnezia{Jc: 3, Jmin: 1, Jmax: 2, H1: 1, H2: 2, H3: 3, H4: 4}).Validate(); err != nil {
		t.Error(err)
	}
	for _, a := range bad {
		if a.Validate() == nil {
			t.Errorf("%+v accepted", a)
		}
	}
}

func TestFormatEndpointAndHostnames(t *testing.T) {
	if FormatEndpoint("vpn.example.com", 51820) != "vpn.example.com:51820" || FormatEndpoint("vpn.example.com:443", 51820) != "vpn.example.com:443" || FormatEndpoint("", 1) != "" {
		t.Fatal("FormatEndpoint")
	}
	for _, ok := range []string{"1.1.1.1", "2606:4700::1111", "corp.example"} {
		if !ValidDNS(ok) {
			t.Errorf("ValidDNS(%q)", ok)
		}
	}
	for _, bad := range []string{"", "a b", "-x.com", "x\ny", "foo_bar.com"} {
		if ValidDNS(bad) {
			t.Errorf("ValidDNS(%q) accepted", bad)
		}
	}
}

func TestParseDump(t *testing.T) {
	out := "priv\tpub\t51820\toff\n" +
		"peerA\t(none)\t1.2.3.4:5\t10.8.0.2/32\t1700000000\t100\t200\t25\n" +
		"peerB\t(none)\t(none)\t10.8.0.3/32,fd00::3/128\t0\t0\t0\toff\n" +
		"peerC\t(none)\t(none)\t(none)\t0\t0\t0\toff\n"
	ps, err := ParseDump([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 3 || fmt.Sprint(ps[0].AllowedIPs) != "[10.8.0.2/32]" || fmt.Sprint(ps[1].AllowedIPs) != "[10.8.0.3/32 fd00::3/128]" || ps[2].AllowedIPs != nil {
		t.Fatalf("allowed IPs: %+v", ps)
	}
	ps = ps[:2]
	if len(ps) != 2 || ps[0].PublicKey != "peerA" || ps[0].RxBytes != 100 || ps[0].TxBytes != 200 || ps[0].Endpoint != "1.2.3.4:5" {
		t.Fatalf("%+v", ps)
	}
	if !ps[1].LatestHandshake.IsZero() || ps[1].Endpoint != "" {
		t.Fatalf("%+v", ps[1])
	}
	if !IsConnected(PeerStat{LatestHandshake: time.Now().Add(-time.Minute)}, time.Now()) || IsConnected(ps[1], time.Now()) {
		t.Fatal("IsConnected")
	}
}

func TestValidEndpoint(t *testing.T) {
	good := []string{
		"vpn.example.com", "vpn.example.com:51820", "203.0.113.7", "203.0.113.7:1",
		"[2001:db8::1]", "[2001:db8::1]:65535", "2001:db8::1",
	}
	for _, s := range good {
		if !ValidEndpoint(s) {
			t.Errorf("ValidEndpoint(%q) = false", s)
		}
	}
	bad := []string{
		"", ":51820", "[]", "[2001:db8::1", "[2001:db8::1]x", "[2001:db8::1]:",
		"vpn.example.com:0", "vpn.example.com:", "vpn.example.com:65536", "vpn.example.com:+80", "vpn.example.com:080",
		"[fe80::1%eth0]:51820", "fe80::1%eth0",
		"[fe80::1%x\n[Interface]\nPostUp = touch /tmp/pwned #]:51820",
		"vpn.example.com\nPostUp = id", "vpn example.com", "[vpn.example.com]:51820",
	}
	for _, s := range bad {
		if ValidEndpoint(s) {
			t.Errorf("ValidEndpoint(%q) = true", s)
		}
	}
}

func TestValidDNSRejectsZones(t *testing.T) {
	for _, s := range []string{"fe80::1%eth0", "fe80::1%x\nPostUp = id", "1.1.1.1\n"} {
		if ValidDNS(s) {
			t.Errorf("ValidDNS(%q) = true", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "2606:4700:4700::1111", "corp.example"} {
		if !ValidDNS(s) {
			t.Errorf("ValidDNS(%q) = false", s)
		}
	}
}

func TestClientConfigRenderRefusesUnsafeValues(t *testing.T) {
	base := ClientConfig{ServerPublicKey: GeneratePresharedKey()}
	cases := []ClientConfig{
		{ServerPublicKey: base.ServerPublicKey, Endpoint: "[fe80::1%x\n[Interface]\nPostUp = id]:51820"},
		{ServerPublicKey: base.ServerPublicKey, DNS: []string{"fe80::1%x\nPostUp = id"}},
		{ServerPublicKey: base.ServerPublicKey, PrivateKey: "x\nPostUp = id"},
		{ServerPublicKey: base.ServerPublicKey, PresharedKey: "x\nPostUp = id"},
		{ServerPublicKey: "x\nPostUp = id"},
	}
	for i, c := range cases {
		if out, err := c.Render(); err == nil {
			t.Errorf("case %d rendered:\n%s", i, out)
		}
	}
	if _, err := base.Render(); err != nil {
		t.Fatalf("base config: %v", err)
	}
}

func TestDerivePresharedKey(t *testing.T) {
	psk := GeneratePresharedKey()
	a, err := DerivePresharedKey(psk, "loc-a")
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := DerivePresharedKey(psk, "loc-a")
	b, _ := DerivePresharedKey(psk, "loc-b")
	other, _ := DerivePresharedKey(GeneratePresharedKey(), "loc-a")
	if a != a2 {
		t.Fatal("not deterministic")
	}
	if a == b || a == psk || a == other || !ValidKey(a) || !ValidKey(b) {
		t.Fatalf("derived keys: %s %s %s %s", psk, a, b, other)
	}
	if _, err := DerivePresharedKey("not a key", "loc-a"); err == nil {
		t.Fatal("an invalid key was accepted")
	}
}

// A peer with a very long line is read too, not left out with the peers
// after it.
func TestParseDumpLongLine(t *testing.T) {
	a, _ := GenerateKeyPair()
	b, _ := GenerateKeyPair()
	var ips []string
	for i := range 6000 {
		ips = append(ips, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	dump := "priv\tpub\t51820\toff\n" +
		a.Public + "\t(none)\t(none)\t" + strings.Join(ips, ",") + "\t0\t0\t0\toff\n" +
		b.Public + "\t(none)\t(none)\t10.8.0.3/32\t0\t0\t0\toff\n"
	ps, err := ParseDump([]byte(dump))
	if err != nil || len(ps) != 2 || len(ps[0].AllowedIPs) != 6000 || ps[1].PublicKey != b.Public {
		t.Fatalf("%d peers, %v", len(ps), err)
	}
}
