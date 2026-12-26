package firewall

import (
	"strings"
	"testing"
)

// Nothing that a client sends by UDP leaves from the port of WireGuard, and
// what it sends from another port keeps it, unless few ports would be left.
func TestNATPorts(t *testing.T) {
	// What the kernel makes of a port when the rule has no range, or when the
	// port is taken.
	class := func(port int) (int, int) {
		switch {
		case port < 512:
			return 1, 511
		case port < 1024:
			return 600, 1023
		}
		return 1024, 65535
	}
	for _, listen := range []int{1, 53, 443, 600, 1023, 1024, 1025, 2047, 2048, 33279, 33280, 51820, 64511, 64512, 65534, 65535} {
		s := &Spec{ListenPort: listen}
		kept := 0
		for port := 0; port <= 65535; port++ {
			low, high := class(port)
			for _, p := range s.natPorts() {
				if port >= p.from && port <= p.to {
					low, high = p.min, p.max
					break
				}
			}
			if low < 1 || high > 65535 || high-low < 400 {
				t.Fatalf("listening on %d, from %d: %d-%d", listen, port, low, high)
			}
			if listen >= low && listen <= high {
				t.Fatalf("listening on %d, from %d: may leave from there: %d-%d", listen, port, low, high)
			}
			if port >= low && port <= high {
				kept++
			}
		}
		if kept < 65535-2*1024 {
			t.Errorf("listening on %d: %d ports are kept", listen, kept)
		}
	}
	if (&Spec{}).natPorts() != nil {
		t.Error("ports without a port")
	}
}

func TestRenderNATPorts(t *testing.T) {
	s := spec(t)
	for _, wan := range []string{"", "eth0"} {
		s.WANInterface = wan
		ipt, nft := "! -o wg0", `!= "wg0"`
		if wan != "" {
			ipt, nft = "-o eth0", `"eth0"`
		}
		mustContain(t, strings.Join(iptTablesOf(s, false, nil), ""),
			"-A WGSUI-POSTROUTING -s 10.8.0.0/24 "+ipt+" -p udp --sport 1024:51820 -j MASQUERADE --to-ports 1024-51819\n"+
				"-A WGSUI-POSTROUTING -s 10.8.0.0/24 "+ipt+" -p udp --sport 51821:65535 -j MASQUERADE --to-ports 51821-65535\n"+
				"-A WGSUI-POSTROUTING -s 10.8.0.0/24 "+ipt+" -j MASQUERADE\n")
		mustContain(t, strings.Join(iptTablesOf(s, true, nil), ""), "-A WGSUI-POSTROUTING -s fd42::/64 "+ipt+" -p udp --sport 1024:51820 -j MASQUERADE --to-ports 1024-51819\n")
		mustContain(t, nftScript(s),
			"\t\tip saddr 10.8.0.0/24 oifname "+nft+" udp sport 1024-51820 masquerade to :1024-51819\n"+
				"\t\tip saddr 10.8.0.0/24 oifname "+nft+" udp sport 51821-65535 masquerade to :51821-65535\n"+
				"\t\tip saddr 10.8.0.0/24 oifname "+nft+" masquerade\n",
			"\t\tip6 saddr fd42::/64 oifname "+nft+" udp sport 1024-51820 masquerade to :1024-51819\n")
	}
}
