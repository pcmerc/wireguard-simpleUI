package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/backup"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

const testPass = "backup passphrase 1"

// cli points the commands at dataDir and captures their output. Standard
// input is not a terminal unless the test says so.
func cli(t *testing.T, dataDir string) *bytes.Buffer {
	t.Helper()
	for _, k := range []string{"WGSUI_CONFIG", "WGSUI_SECRET_KEY", "WGSUI_SECRET_KEY_FILE", "WGSUI_BACKUP_PASSPHRASE", "WGSUI_BACKUP_PASSPHRASE_FILE", "WGSUI_BACKUP_DIR", "WGSUI_DB_DRIVER", "WGSUI_DB_DSN"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	t.Setenv("WGSUI_DATA_DIR", dataDir)
	t.Setenv("WGSUI_WG_IMPLEMENTATION", "mock")
	t.Setenv("WGSUI_ADMIN_PASSWORD", "Shot-Test-Pass-2026!")
	var out bytes.Buffer
	stdin, stdout, stderr = strings.NewReader(""), &out, &out
	isTerminal = func() bool { return false }
	readSecret = func() (string, error) { return "", errors.New("no terminal") }
	t.Cleanup(func() {
		stdin, stdout, stderr = os.Stdin, os.Stdout, os.Stderr
	})
	return &out
}

// startServer initializes a server in dataDir the way the service does,
// adds a client and returns the key.
func startServer(t *testing.T, dataDir, client string) []byte {
	t.Helper()
	cli(t, dataDir)
	ctx := context.Background()
	cfg, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	key, err := secure.LoadOrCreateMasterKey(filepath.Join(dataDir, "secret.key"), cfg.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	st := initService(t, cfg, key)
	defer st.Close()
	if err := st.CreateClient(ctx, &store.Client{Name: client, PublicKey: client + "-pub", Addresses: []string{"10.8.0.9/32"}}); err != nil {
		t.Fatal(err)
	}
	return key
}

// initService opens the store and runs the service's start-up checks,
// which fail when the key does not decrypt the data.
func initService(t *testing.T, cfg *config.Config, key []byte) *store.Store {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, cfg.Database.Driver, cfg.Database.DSN, cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	box, err := secure.NewBox(key)
	if err != nil {
		t.Fatal(err)
	}
	svc := &core.Service{Cfg: cfg, Store: st, Box: box, Log: slog.New(slog.DiscardHandler)}
	if err := svc.Init(ctx); err != nil {
		st.Close()
		t.Fatal(err)
	}
	return st
}

// state describes a data directory: its key, clients and audit actions.
func state(t *testing.T, dataDir string) (key string, clients, actions []string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dataDir, "secret.key"))
	if err == nil {
		key = strings.TrimSpace(string(b))
	}
	if _, err := os.Stat(filepath.Join(dataDir, "wireguard-simpleui.db")); err != nil {
		return key, nil, nil
	}
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite", "", dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cs, err := st.ListClients(ctx, store.ClientScope{All: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		clients = append(clients, c.Name)
	}
	entries, _, err := st.ListAudit(ctx, "", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		actions = append(actions, e.Action)
	}
	return key, clients, actions
}

func passFile(t *testing.T, pass string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(p, []byte(pass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func makeBackup(t *testing.T, dataDir string) string {
	t.Helper()
	out := cli(t, dataDir)
	file := filepath.Join(t.TempDir(), "server.wgsbk")
	if err := runBackup("", passFile(t, testPass), file); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return file
}

func TestBackupCommand(t *testing.T) {
	src := t.TempDir()
	key := startServer(t, src, "laptop")
	file := makeBackup(t, src)
	fi, err := os.Stat(file)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup file: %v %v", fi, err)
	}
	c, err := backup.ReadFile(file, testPass)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.MasterKey, key) || len(c.Tables["clients"]) != 1 || len(c.Tables["app_users"]) != 1 || c.AppVersion != version {
		t.Fatalf("contents: key %v, %s", bytes.Equal(c.MasterKey, key), summary(&c.Dump))
	}
	if _, _, actions := state(t, src); actions[0] != "backup.created" {
		t.Fatalf("audit: %v", actions)
	}

	// Refusals.
	out := cli(t, src)
	if err := runBackup("", passFile(t, testPass), file); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("overwrote a file: %v", err)
	}
	other := filepath.Join(t.TempDir(), "b.wgsbk")
	if err := runBackup("", passFile(t, "short"), other); !errors.Is(err, backup.ErrPassphrase) {
		t.Fatalf("short passphrase: %v", err)
	}
	if err := runBackup("", "", other); err == nil || !strings.Contains(err.Error(), "no passphrase") {
		t.Fatalf("no passphrase: %v", err)
	}
	// From a terminal the passphrase is asked twice.
	isTerminal = func() bool { return true }
	answers := []string{testPass, testPass + "x"}
	readSecret = func() (string, error) { a := answers[0]; answers = answers[1:]; return a, nil }
	if err := runBackup("", "", other); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("mismatch: %v", err)
	}
	answers = []string{testPass, testPass}
	if err := runBackup("", "", other); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// A configured passphrase is used without asking.
	t.Setenv("WGSUI_BACKUP_PASSPHRASE", "configured passphrase")
	readSecret = func() (string, error) { t.Fatal("asked for a passphrase"); return "", nil }
	third := filepath.Join(t.TempDir(), "c.wgsbk")
	if err := runBackup("", "", third); err != nil {
		t.Fatal(err)
	}
	if _, err := backup.ReadFile(third, "configured passphrase"); err != nil {
		t.Fatal(err)
	}

	// No database: nothing is created.
	empty := t.TempDir()
	cli(t, empty)
	if err := runBackup("", passFile(t, testPass), filepath.Join(empty, "x.wgsbk")); err == nil {
		t.Fatal("backup without a key or database")
	}
	os.WriteFile(filepath.Join(empty, "secret.key"), []byte(base64.StdEncoding.EncodeToString(key)), 0o600)
	if err := runBackup("", passFile(t, testPass), filepath.Join(empty, "x.wgsbk")); !errors.Is(err, store.ErrNoDatabase) {
		t.Fatalf("no database: %v", err)
	}
	if entries, _ := os.ReadDir(empty); len(entries) != 1 {
		t.Fatalf("files created: %v", entries)
	}

	// A key that does not match the data is refused.
	cli(t, src)
	t.Setenv("WGSUI_SECRET_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
	if err := runBackup("", passFile(t, testPass), filepath.Join(t.TempDir(), "x.wgsbk")); err == nil || !strings.Contains(err.Error(), "does not decrypt") {
		t.Fatalf("wrong key: %v", err)
	}
}

// A restore onto a new server brings the data and the key.
func TestRestoreNewServer(t *testing.T) {
	src := t.TempDir()
	key := startServer(t, src, "laptop")
	file := makeBackup(t, src)

	dst := t.TempDir()
	out := cli(t, dst)
	if err := runRestore(restoreOptions{passFile: passFile(t, testPass), yes: true, file: file}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	gotKey, clients, actions := state(t, dst)
	if gotKey != base64.StdEncoding.EncodeToString(key) || len(clients) != 1 || clients[0] != "laptop" || actions[0] != "backup.restored" {
		t.Fatalf("restored: key %v, clients %v, audit %v", gotKey == base64.StdEncoding.EncodeToString(key), clients, actions)
	}
	if fi, err := os.Stat(filepath.Join(dst, "secret.key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(dst, "backups")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a safety backup was made of an empty database")
	}
	cfg, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	initService(t, cfg, key).Close()
}

// A restore onto a server in use keeps its data and key aside.
func TestRestoreExistingServer(t *testing.T) {
	src := t.TempDir()
	key := startServer(t, src, "laptop")
	file := makeBackup(t, src)

	dst := t.TempDir()
	oldKey := startServer(t, dst, "phone")
	out := cli(t, dst)

	// Confirmation: refused without a terminal, then typed.
	err := runRestore(restoreOptions{passFile: passFile(t, testPass), file: file})
	if err == nil || !strings.Contains(err.Error(), "-yes") {
		t.Fatalf("no confirmation: %v", err)
	}
	isTerminal = func() bool { return true }
	stdin = strings.NewReader("yes\n")
	if err := runRestore(restoreOptions{passFile: passFile(t, testPass), file: file}); err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("wrong answer: %v", err)
	}
	if _, clients, _ := state(t, dst); len(clients) != 1 || clients[0] != "phone" {
		t.Fatalf("changed before confirmation: %v", clients)
	}
	stdin = strings.NewReader("restore\n")
	if err := runRestore(restoreOptions{passFile: passFile(t, testPass), file: file}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	gotKey, clients, _ := state(t, dst)
	if gotKey != base64.StdEncoding.EncodeToString(key) || len(clients) != 1 || clients[0] != "laptop" {
		t.Fatalf("restored: clients %v", clients)
	}
	replaced, _ := filepath.Glob(filepath.Join(dst, "secret.key.replaced-*"))
	if len(replaced) != 1 {
		t.Fatalf("old key: %v", replaced)
	}
	if b, _ := os.ReadFile(replaced[0]); strings.TrimSpace(string(b)) != base64.StdEncoding.EncodeToString(oldKey) {
		t.Fatal("old key not kept")
	}
	saved, _ := filepath.Glob(filepath.Join(dst, "backups", "wireguard-simpleui-before-restore-*.wgsbk"))
	if len(saved) != 1 {
		t.Fatalf("safety backup: %v", saved)
	}
	c, err := backup.ReadFile(saved[0], testPass)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.MasterKey, oldKey) || len(c.Tables["clients"]) != 1 || c.Tables["clients"][0]["name"] != "phone" {
		t.Fatalf("safety backup holds %s", summary(&c.Dump))
	}
	// Scheduled backups are pruned by name; the safety backup is not theirs.
	if files, _ := backup.List(filepath.Join(dst, "backups")); len(files) != 0 {
		t.Fatalf("safety backup counts as a scheduled one: %v", files)
	}
	cfg, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	initService(t, cfg, key).Close()

	// Restoring the safety backup brings the old server back.
	if err := runRestore(restoreOptions{passFile: passFile(t, testPass), yes: true, file: saved[0]}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if gotKey, clients, _ := state(t, dst); gotKey != base64.StdEncoding.EncodeToString(oldKey) || clients[0] != "phone" {
		t.Fatalf("undo: %v", clients)
	}
}

func TestRestoreRefusals(t *testing.T) {
	src := t.TempDir()
	startServer(t, src, "laptop")
	file := makeBackup(t, src)
	dst := t.TempDir()
	dstKey := startServer(t, dst, "phone")
	unchanged := func() {
		t.Helper()
		key, clients, actions := state(t, dst)
		if key != base64.StdEncoding.EncodeToString(dstKey) || len(clients) != 1 || clients[0] != "phone" {
			t.Fatalf("data changed: %v", clients)
		}
		for _, a := range actions {
			if strings.HasPrefix(a, "backup.") {
				t.Fatalf("audit: %v", actions)
			}
		}
		if m, _ := filepath.Glob(filepath.Join(dst, "*.restoring")); len(m) != 0 {
			t.Fatalf("left over: %v", m)
		}
	}
	opts := func() restoreOptions {
		return restoreOptions{passFile: passFile(t, testPass), yes: true, file: file}
	}

	// While the service runs.
	cli(t, dst)
	lock, err := lockDataDir(dst)
	if err != nil {
		t.Fatal(err)
	}
	if err := runRestore(opts()); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("restored under a running service: %v", err)
	}
	if _, err := lockDataDir(dst); !errors.Is(err, errLocked) {
		t.Fatalf("second lock: %v", err)
	}
	lock.Close()
	unchanged()

	// Wrong passphrase, not a backup, missing file.
	o := opts()
	o.passFile = passFile(t, "wrong passphrase")
	if err := runRestore(o); !errors.Is(err, backup.ErrDecrypt) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	o = opts()
	o.file = filepath.Join(dst, "secret.key")
	if err := runRestore(o); !errors.Is(err, backup.ErrNotBackup) {
		t.Fatalf("not a backup: %v", err)
	}
	o = opts()
	o.passFile = "-"
	o.yes = false
	if err := runRestore(o); err == nil {
		t.Fatal("passphrase and confirmation both from standard input")
	}
	unchanged()

	// A backup whose key does not open its data.
	c, err := backup.ReadFile(file, testPass)
	if err != nil {
		t.Fatal(err)
	}
	c.MasterKey = bytes.Repeat([]byte{9}, 32)
	forged := filepath.Join(t.TempDir(), "forged.wgsbk")
	if err := backup.WriteFile(forged, c, testPass); err != nil {
		t.Fatal(err)
	}
	o = opts()
	o.file = forged
	if err := runRestore(o); err == nil || !strings.Contains(err.Error(), "does not decrypt") {
		t.Fatalf("mismatched key: %v", err)
	}
	// A backup from a newer schema.
	c.MasterKey = dstKey
	c.SchemaVersion = store.SchemaVersion() + 1
	newer := filepath.Join(t.TempDir(), "newer.wgsbk")
	if err := backup.WriteFile(newer, c, testPass); err != nil {
		t.Fatal(err)
	}
	o = opts()
	o.file = newer
	if err := runRestore(o); !errors.Is(err, backup.ErrNewer) {
		t.Fatalf("newer schema: %v", err)
	}
	unchanged()
	if m, _ := filepath.Glob(filepath.Join(dst, "backups", "*")); len(m) != 0 {
		t.Fatalf("safety backup before a refusal: %v", m)
	}
}

// With the key in the configuration, the restore never writes a key in its
// place: it asks for -key-out when the keys differ.
func TestRestoreConfiguredKey(t *testing.T) {
	src := t.TempDir()
	key := startServer(t, src, "laptop")
	file := makeBackup(t, src)

	dst := t.TempDir()
	cli(t, dst)
	other := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	t.Setenv("WGSUI_SECRET_KEY", other)
	o := restoreOptions{passFile: passFile(t, testPass), yes: true, file: file}
	if err := runRestore(o); err == nil || !strings.Contains(err.Error(), "-key-out") {
		t.Fatalf("different configured key: %v", err)
	}
	o.keyOut = filepath.Join(t.TempDir(), "restored.key")
	if err := runRestore(o); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(o.keyOut)
	if err != nil || strings.TrimSpace(string(b)) != base64.StdEncoding.EncodeToString(key) {
		t.Fatalf("key-out: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "secret.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrote secret.key although the key is configured")
	}
	// -key-out never overwrites.
	if err := runRestore(o); err == nil {
		t.Fatal("overwrote the -key-out file")
	}

	// The same key configured: nothing to write.
	t.Setenv("WGSUI_SECRET_KEY", base64.StdEncoding.EncodeToString(key))
	o.keyOut = ""
	if err := runRestore(o); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dst, "secret.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrote secret.key although the key is configured")
	}
}

func TestParseArgs(t *testing.T) {
	cli(t, t.TempDir())
	if code := restoreCommand([]string{"a", "b"}); code != 2 {
		t.Fatalf("two files: %d", code)
	}
	if code := backupCommand(nil); code != 2 {
		t.Fatalf("no file: %d", code)
	}
	if code := backupCommand([]string{"-nope", "x"}); code != 2 {
		t.Fatalf("unknown flag: %d", code)
	}
}

// A worker has no database: backing it up or restoring onto it would
// mislead, so both refuse.
func TestWorkerBackupRefused(t *testing.T) {
	t.Setenv("WGSUI_DATA_DIR", t.TempDir())
	t.Setenv("WGSUI_CLUSTER_MODE", "worker")
	if err := runBackup("", passFile(t, testPass), filepath.Join(t.TempDir(), "x.wgsbk")); !errors.Is(err, errWorkerBackup) {
		t.Fatalf("backup: %v", err)
	}
	if err := runRestore(restoreOptions{passFile: passFile(t, testPass), yes: true, file: "x.wgsbk"}); !errors.Is(err, errWorkerBackup) {
		t.Fatalf("restore: %v", err)
	}
}
