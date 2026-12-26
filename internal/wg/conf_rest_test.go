package wg

import (
	"strings"
	"testing"
)

// The headers of AmneziaWG can be any number from 5 on, and those of WireGuard
// itself only where they are.
func TestAmneziaHeaders(t *testing.T) {
	for _, a := range []Amnezia{
		{H1: 5}, {H4: 4294967295}, {H1: 1148276543, H2: 2, H3: 873456123, H4: 5},
		{Jc: 128, Jmin: 1280, Jmax: 1280, S1: 1132, S2: 1187}, {S1: 10}, {S2: 1188, S1: 1131},
	} {
		if err := a.Validate(); err != nil {
			t.Errorf("%+v: %v", a, err)
		}
	}
	for _, a := range []Amnezia{
		{H1: 4}, {H2: 1}, {H3: 4}, {H4: 3}, {H1: 7, H4: 7}, {Jc: 129}, {Jmax: 1281}, {S1: 1133}, {S2: 1189}, {S2: 56}, {S1: 1132, S2: 1188}, {Jc: -1}, {S1: -1},
	} {
		if a.Validate() == nil {
			t.Errorf("%+v accepted", a)
		}
	}
}

func TestHostnameLength(t *testing.T) {
	label := strings.Repeat("a", 63)
	name := strings.Join([]string{label, label, label, strings.Repeat("b", 61)}, ".")
	if len(name) != 253 || !ValidHostname(name) || ValidHostname(name+"b") || ValidHostname(strings.Repeat("a", 64)) || ValidHostname("") {
		t.Error("length of a host name")
	}
}
