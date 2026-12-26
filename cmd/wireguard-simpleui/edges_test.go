package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A restore goes on with the key that an earlier one wrote with -key-out, and
// takes no other key for it.
func TestRestoreKeyOutOfBefore(t *testing.T) {
	src := t.TempDir()
	key := startServer(t, src, "laptop")
	file := makeBackup(t, src)
	dst := t.TempDir()
	cli(t, dst)
	t.Setenv("WGSUI_SECRET_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)))
	o := restoreOptions{passFile: passFile(t, testPass), yes: true, file: file, keyOut: filepath.Join(t.TempDir(), "restored.key")}
	other := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32)) + "\n"
	for what, text := range map[string]string{"another key": other, "no key": "x\n", "nothing": ""} {
		if err := os.WriteFile(o.keyOut, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := runRestore(o); err == nil || !strings.Contains(err.Error(), "already exists") {
			t.Errorf("%s: %v", what, err)
		}
		if b, err := os.ReadFile(o.keyOut); err != nil || string(b) != text {
			t.Errorf("%s: the file was changed: %q %v", what, b, err)
		}
		if _, clients, _ := state(t, dst); clients != nil {
			t.Errorf("%s: restored %v", what, clients)
		}
	}
	if err := os.WriteFile(o.keyOut, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runRestore(o); err != nil {
		t.Error(err)
	}
	if _, clients, _ := state(t, dst); len(clients) != 1 {
		t.Errorf("%v", clients)
	}
	// Not over something that is no file.
	o.keyOut = t.TempDir()
	if err := runRestore(o); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("a directory: %v", err)
	}
}

// A configured key that is none stops a restore before anything is changed.
func TestRestoreBadConfiguredKey(t *testing.T) {
	src := t.TempDir()
	startServer(t, src, "laptop")
	file := makeBackup(t, src)
	dst := t.TempDir()
	cli(t, dst)
	t.Setenv("WGSUI_SECRET_KEY", "short")
	o := restoreOptions{passFile: passFile(t, testPass), yes: true, file: file, keyOut: filepath.Join(t.TempDir(), "restored.key")}
	if err := runRestore(o); err == nil || !strings.Contains(err.Error(), "secret key") {
		t.Error(err)
	}
	if _, err := os.Stat(o.keyOut); err == nil {
		t.Error("the key of the backup was written")
	}
	if _, clients, _ := state(t, dst); clients != nil {
		t.Errorf("restored %v", clients)
	}
}

// The program's own log has no email address in full.
func TestLogHidesAddresses(t *testing.T) {
	var log bytes.Buffer
	newLogger(&log, "info").Info("audit", "target", "jo.doe@example.com", "err", errors.New("<jo.doe@example.com>"))
	if s := log.String(); strings.Contains(s, "jo.doe") || strings.Count(s, "j***@example.com") != 2 {
		t.Error(s)
	}
}
