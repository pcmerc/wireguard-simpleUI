package main

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A key file named in the configuration that others can read is warned
// about, inside the data directory or elsewhere, and left as it is; the
// data directory's own secrets are restricted.
func TestWarnReadableKeyFile(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.Mkdir(data, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, keyFile := range []string{filepath.Join(dir, "key"), filepath.Join(data, "other.key")} {
		if err := os.WriteFile(keyFile, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(keyFile, 0o644); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		restrictDataPermissions(slog.New(slog.NewTextHandler(&out, nil)), data, keyFile)
		if !strings.Contains(out.String(), "the secret key file is readable by group or others") {
			t.Errorf("%s: no warning in:\n%s", keyFile, out.String())
		}
		if fi, err := os.Stat(keyFile); err != nil || fi.Mode().Perm() != 0o644 {
			t.Errorf("%s: mode changed: %v %v", keyFile, fi.Mode(), err)
		}
		if fi, err := os.Stat(data); err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("data directory still open: %v %v", fi.Mode(), err)
		}
		// Not about a private one, nor without one.
		if err := os.Chmod(keyFile, 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		restrictDataPermissions(slog.New(slog.NewTextHandler(&out, nil)), data, keyFile)
		restrictDataPermissions(slog.New(slog.NewTextHandler(&out, nil)), data, "")
		if strings.Contains(out.String(), "readable") {
			t.Errorf("%s: warning for a private key file:\n%s", keyFile, out.String())
		}
	}
}
