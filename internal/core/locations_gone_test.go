package core

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// A location that somebody deletes while a client's configurations are made is
// left out of them.
func TestConfigsWithoutDeletedLocation(t *testing.T) {
	svc := mainService(t)
	c := mkClient(t, svc, "laptop", "")
	for try := range 20 {
		var locs []*store.Location
		for i := range 6 {
			fp := strings.Repeat(fmt.Sprintf("%x", i+1), 60) + fmt.Sprintf("%04x", try)
			locs = append(locs, join(t, svc, mkLocation(t, svc, fmt.Sprintf("l%d-%d", try, i), ""), fp))
		}
		gone := make(chan error, 1)
		go func() { gone <- svc.DeleteLocation(t.Context(), locs[5]) }()
		for ended := false; !ended; {
			select {
			case err := <-gone:
				if ended = true; err != nil {
					t.Fatal(err)
				}
			default:
			}
			if _, err := svc.ClientConfigs(t.Context(), c); err != nil {
				t.Fatal(err)
			}
		}
		for _, l := range locs[:5] {
			if err := svc.DeleteLocation(t.Context(), l); err != nil {
				t.Fatal(err)
			}
		}
	}
}
