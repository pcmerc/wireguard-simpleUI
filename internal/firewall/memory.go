package firewall

import (
	"context"
	"errors"
	"strings"
	"sync"
)

// NewMemoryRunner returns a Runner that runs nothing: it keeps the last rule
// set given to each tool, and answers as if that were loaded. It is for
// development without a WireGuard device, and for tests.
func NewMemoryRunner() Runner {
	var mu sync.Mutex
	loaded := map[string]string{} // by tool: nft, iptables, ip6tables; the limits apart
	absent := errors.New("not loaded")
	return func(_ context.Context, stdin, name string, args ...string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		line := " " + strings.Join(args, " ") + " "
		if strings.Contains(stdin+line, nftLimits) || strings.Contains(stdin+line, iptLimits) {
			name += "+limits"
		}
		if strings.HasPrefix(name, "nft") {
			switch {
			case strings.Contains(line, " -c "):
				return "", nil // it only checks
			case strings.Contains(stdin, "chain "):
				loaded[name] = stdin
			case stdin != "":
				delete(loaded, name) // Cleanup
			case strings.Contains(line, " list ") && loaded[name] == "":
				return "Error: " + noTable, absent
			}
			return loaded[name], nil
		}
		tool := strings.NewReplacer("-restore", "", "-save", "").Replace(name)
		switch {
		case strings.Contains(stdin, iptPrefix+"TRY"):
		case stdin != "":
			if !strings.Contains(stdin, "\n-X ") { // that removes unused chains
				loaded[tool] = stdin
			}
		case strings.Contains(line, " -D "):
			delete(loaded, tool)
			return "", absent
		case strings.Contains(line, " -C ") && loaded[tool] == "":
			return "", absent
		}
		if _, rest, ok := strings.Cut(line, " -t "); ok && strings.Contains(line, " -S ") {
			table, _, _ := strings.Cut(rest, " ")
			_, rules, _ := strings.Cut("\n"+loaded[tool], "\n*"+table+"\n")
			rules, _, _ = strings.Cut(rules, "COMMIT\n")
			return rules, nil
		}
		return loaded[tool], nil
	}
}
