package core

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnableForwarding(t *testing.T) {
	dir := t.TempDir()
	on := filepath.Join(dir, "on")
	off := filepath.Join(dir, "off")
	missing := filepath.Join(dir, "missing")
	for p, v := range map[string]string{on: "1\n", off: "0\n"} {
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Already enabled but read-only, as /proc/sys is inside a container.
	roOn := filepath.Join(dir, "ro-on")
	if err := os.WriteFile(roOn, []byte("1\n"), 0o400); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	enableForwarding(log, []string{on, roOn, off, missing})

	if b, _ := os.ReadFile(off); strings.TrimSpace(string(b)) != "1" {
		t.Errorf("off sysctl not enabled: %q", b)
	}
	out := buf.String()
	if strings.Contains(out, "level=WARN") {
		t.Errorf("unexpected warning when forwarding is already on or the sysctl is absent:\n%s", out)
	}

	// A path that can be neither read nor written as a file (even by root)
	// stands in for a sysctl that is off on a read-only /proc/sys.
	buf.Reset()
	enableForwarding(log, []string{dir})
	if !strings.Contains(buf.String(), "level=WARN") {
		t.Errorf("expected a warning when forwarding is off and can't be enabled, got:\n%s", buf.String())
	}
}
