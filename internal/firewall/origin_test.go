package firewall

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Where the kernel cannot tell by which interface a sender is reached, the
// clients are restricted all the same, it is said once, and it is tried again
// each time. A failure for another reason stays one.
func TestKernelWithoutOrigin(t *testing.T) {
	ctx := t.Context()
	for backend, word := range map[string]string{BackendNFTables: "fib saddr", BackendIPTables: "-m rpfilter"} {
		var log bytes.Buffer
		mem, lacks, broken, tries := NewMemoryRunner(), true, false, 0
		var last string
		m := NewManager(func(ctx context.Context, stdin, name string, args ...string) (string, error) {
			if strings.Contains(stdin, word) {
				tries++
				if lacks {
					return "", errors.New("exit status 1: Could not process rule: No such file or directory")
				}
			}
			if strings.Contains(stdin, "FORWARD") || strings.Contains(stdin, "forward") {
				if broken {
					return "", errors.New("exit status 4")
				}
				last += stdin
			}
			return mem(ctx, stdin, name, args...)
		}, slog.New(slog.NewTextHandler(&log, nil)))
		apply := func() error {
			last, tries = "", 0
			return m.Apply(ctx, backend, spec(t))
		}
		for range 2 {
			if err := apply(); err != nil || last == "" || strings.Contains(last, word) || !strings.Contains(strings.ToLower(last), "from") || tries == 0 || gone(ctx, m) {
				t.Fatalf("%s: %v, %d tries, loaded %q", backend, err, tries, last)
			}
		}
		if n := strings.Count(log.String(), "cannot tell by which interface"); n != 1 {
			t.Errorf("%s: said %d times: %s", backend, n, log.String())
		}
		lacks = false
		if err := apply(); err != nil || !strings.Contains(last, word) {
			t.Errorf("%s: with it: %v, loaded %q", backend, err, last)
		}
		broken = true
		if err := apply(); err == nil {
			t.Errorf("%s: no error", backend)
		}
		broken = false
		if err := apply(); err != nil || !strings.Contains(last, word) || gone(ctx, m) {
			t.Errorf("%s: after a failure: %v, loaded %q", backend, err, last)
		}
	}
}

// A backend that was found once is not given up because looking for it fails.
func TestAutoKeepsBackend(t *testing.T) {
	dir := t.TempDir() // the only tool there is
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	ctx := t.Context()
	mem, broken := NewMemoryRunner(), false
	m := NewManager(func(ctx context.Context, stdin, name string, args ...string) (string, error) {
		if broken && len(args) > 0 && args[0] == "-c" {
			return "", errors.New("exit status 1")
		}
		return mem(ctx, stdin, name, args...)
	}, nil)
	s := &Spec{Interface: "wg0", Networks: spec(t).Networks, NAT: true}
	if err := m.Apply(ctx, BackendAuto, s); err != nil {
		t.Fatal(err)
	}
	broken = true
	if err := m.Apply(ctx, BackendAuto, s); err != nil {
		t.Fatal(err)
	}
	if name, err := m.Status(); name != BackendNFTables || err != nil {
		t.Error(name, err)
	}
	if out, _ := mem(ctx, "", "nft", "list", "chain", "inet", nftTable, "forward"); !strings.Contains(out, "masquerade") {
		t.Errorf("the rules are gone: %s", out)
	}
	if err := m.Apply(ctx, BackendNone, s); err != nil {
		t.Fatal(err)
	}
	if name, _ := m.Status(); name != BackendNone {
		t.Error(name)
	}
}
