package firewall

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
)

// Speed limits that could not be set are an error, also when the program is
// not there or does not answer; without any, one that is missing is none.
func TestLimitsNotSet(t *testing.T) {
	limited := &Limits{Interface: "wg0", List: []Limit{{ID: "ab", Up: 1000, Members: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/32")}}}}
	none := &Limits{Interface: "wg0"}
	failing := func(err error, on string) Runner {
		return func(_ context.Context, _ string, name string, args ...string) (string, error) {
			if strings.Contains(name+" "+strings.Join(args, " "), on) {
				return "", fmt.Errorf("run: %w", err)
			}
			return "", nil
		}
	}
	for _, x := range []struct {
		what string
		b    Backend
		l    *Limits
		ok   bool
	}{
		{"no nft", &NFTables{run: failing(exec.ErrNotFound, "nft")}, limited, false},
		{"no nft, no limits", &NFTables{run: failing(exec.ErrNotFound, "nft")}, none, true},
		{"nft hangs", &NFTables{run: failing(context.DeadlineExceeded, "nft")}, none, false},
		{"no iptables-restore", &IPTables{run: failing(exec.ErrNotFound, "iptables-restore")}, limited, false},
		{"no iptables, no limits", &IPTables{run: failing(exec.ErrNotFound, "tables")}, none, true},
		{"iptables hangs", &IPTables{run: failing(context.DeadlineExceeded, "-C")}, limited, false},
		{"iptables hangs, no limits", &IPTables{run: failing(context.DeadlineExceeded, "-S")}, none, false},
		{"no backend", noneBackend{}, limited, false},
		{"no backend, no limits", noneBackend{}, none, true},
	} {
		if _, err := x.b.ApplyLimits(t.Context(), x.l); (err == nil) != x.ok {
			t.Errorf("%s: %v", x.what, err)
		}
	}
	m := NewManager(NewMemoryRunner(), slog.New(slog.DiscardHandler))
	m.backend = noneBackend{}
	if err := m.ApplyLimits(t.Context(), limited); !errors.Is(err, ErrNoLimits) || !errors.Is(m.LimitsErr(), ErrNoLimits) {
		t.Error(err, m.LimitsErr())
	}
	if err := m.ApplyLimits(t.Context(), none); err != nil || m.LimitsErr() != nil {
		t.Error(err, m.LimitsErr())
	}
}
