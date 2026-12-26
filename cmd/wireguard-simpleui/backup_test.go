package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/backup"
	"github.com/pcmerc/wireguard-simpleui/internal/cluster"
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
	for _, k := range []string{"WGSUI_CONFIG", "WGSUI_SECRET_KEY", "WGSUI_SECRET_KEY_FILE", "WGSUI_BACKUP_PASSPHRASE", "WGSUI_BACKUP_PASSPHRASE_FILE", "WGSUI_BACKUP_DIR", "WGSUI_DB_DRIVER", "WGSUI_DB_DSN", "WGSUI_AUDIT_FORWARD"} {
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
	entries, _, err := st.ListAudit(ctx, store.AuditFilter{}, 100, 0)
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
	// A terminal would damage it.
	if tty, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0); err != nil {
		t.Log("no terminal to try:", err)
	} else {
		before := stdout
		stdout = tty
		err := runBackup("", passFile(t, testPass), "-")
		stdout = before
		tty.Close()
		if err == nil || !strings.Contains(err.Error(), "is a terminal") {
			t.Errorf("a backup to a terminal: %v", err)
		}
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
	if files, _ := backup.List(filepath.Join(dst, "backups"), time.Now()); len(files) != 0 {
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
	if err := backup.WriteFile(context.Background(), forged, c, testPass); err != nil {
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
	if err := backup.WriteFile(context.Background(), newer, c, testPass); err != nil {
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

// The current data is saved before a restore whenever there is any, with
// a key that opens it; if it cannot be, the restore stops before it asks.
func TestRestoreSafetyCopy(t *testing.T) {
	src := t.TempDir()
	startServer(t, src, "laptop")
	file := makeBackup(t, src)
	opts := func() restoreOptions {
		return restoreOptions{passFile: passFile(t, testPass), yes: true, file: file}
	}
	copies := func(dir string) []string {
		m, _ := filepath.Glob(filepath.Join(dir, "backups", "wireguard-simpleui-before-restore-*.wgsbk"))
		return m
	}

	// No users, but clients: saved, with the configured backup passphrase.
	dst := t.TempDir()
	startServer(t, dst, "phone")
	cli(t, dst)
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite", "", dst)
	if err != nil {
		t.Fatal(err)
	}
	users, _ := st.ListUsers(ctx)
	for _, u := range users {
		// The last enabled administrator is deleted only once disabled.
		u.Disabled = true
		if err := st.UpdateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		if _, err := st.DeleteUser(ctx, u.ID); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	t.Setenv("WGSUI_BACKUP_PASSPHRASE", "configured passphrase")
	if err := runRestore(opts()); err != nil {
		t.Fatal(err)
	}
	saved := copies(dst)
	if len(saved) != 1 {
		t.Fatalf("safety copies: %v", saved)
	}
	c, err := backup.ReadFile(saved[0], "configured passphrase")
	if err != nil || len(c.Tables["clients"]) != 1 || c.Tables["clients"][0]["name"] != "phone" {
		t.Fatalf("safety copy: %v", err)
	}

	// The key of the current data cannot be read.
	dst = t.TempDir()
	startServer(t, dst, "phone")
	out := cli(t, dst)
	if err := os.Rename(filepath.Join(dst, "secret.key"), filepath.Join(dst, "elsewhere.key")); err != nil {
		t.Fatal(err)
	}
	if err := runRestore(opts()); err == nil || !strings.Contains(err.Error(), "-no-safety-copy") {
		t.Fatalf("no key for the current data: %v", err)
	}
	if _, clients, _ := state(t, dst); len(clients) != 1 || clients[0] != "phone" || len(copies(dst)) != 0 {
		t.Fatalf("changed: %v", clients)
	}
	// The key does not open the current data.
	os.WriteFile(filepath.Join(dst, "secret.key"), []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, 32))+"\n"), 0o600)
	if err := runRestore(opts()); err == nil || !strings.Contains(err.Error(), "-no-safety-copy") {
		t.Fatalf("wrong key for the current data: %v", err)
	}
	if _, clients, _ := state(t, dst); len(clients) != 1 || clients[0] != "phone" {
		t.Fatalf("changed: %v", clients)
	}
	o := opts()
	o.noSafetyCopy = true
	if err := runRestore(o); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, clients, _ := state(t, dst); len(clients) != 1 || clients[0] != "laptop" || len(copies(dst)) != 0 {
		t.Fatalf("restore without a copy: %v %v", clients, copies(dst))
	}
	if !strings.Contains(out.String(), "NOT saved first") {
		t.Fatalf("output: %s", out)
	}
}

// A service that recorded that it uses the database stops a restore,
// however old the record (the clocks of the hosts may differ), unless
// forced. The record of a process of this host that no longer runs does
// not count.
func TestRestoreRunningElsewhere(t *testing.T) {
	src := t.TempDir()
	startServer(t, src, "laptop")
	file := makeBackup(t, src)
	dst := t.TempDir()
	startServer(t, dst, "phone")
	out := cli(t, dst)
	ctx := context.Background()
	mark := func(in *store.Instance) {
		t.Helper()
		st, err := store.Open(ctx, "sqlite", "", dst)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		if err := st.MarkRunning(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	self, space := core.Here()
	// A process of this host that no longer runs: a high PID nothing uses.
	mark(&store.Instance{ID: "gone", Host: self, PID: 1 << 22, Space: space, At: time.Now().Unix()})
	o := restoreOptions{passFile: passFile(t, testPass), yes: true, file: file}
	// The same process id of another host of the same name, or of an earlier
	// version, which does not tell, can be one that runs.
	for _, in := range []*store.Instance{{ID: "clone", Host: self, PID: 1 << 22, Space: "another start"}, {ID: "clone", Host: self, PID: 1 << 22}} {
		mark(in)
		if err := runRestore(o); err == nil || !strings.Contains(err.Error(), "process 4194304") {
			t.Fatalf("restored under a service on a host of the same name: %v", err)
		}
	}
	mark(&store.Instance{ID: "clone", Host: self, PID: 1 << 22, Space: space})
	mark(&store.Instance{ID: "old", Host: "vpn3.example.com", PID: 7, At: time.Now().Add(-48 * time.Hour).Unix()})
	if err := runRestore(o); err == nil || !strings.Contains(err.Error(), "vpn3.example.com, process 7") || !strings.Contains(err.Error(), "-force") {
		t.Fatalf("restored under a service elsewhere: %v", err)
	}
	if _, clients, _ := state(t, dst); clients[0] != "phone" {
		t.Fatalf("changed: %v", clients)
	}
	o.force = true
	if err := runRestore(o); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, clients, _ := state(t, dst); clients[0] != "laptop" {
		t.Fatalf("not restored: %v", clients)
	}
	if !strings.Contains(out.String(), "process 4194304 of this host, which no longer runs") {
		t.Fatalf("output: %s", out)
	}
}

// startsMeanwhile is standard input that records a service using the
// database while the restore waits for its confirmation.
type startsMeanwhile struct {
	t    *testing.T
	dir  string
	done bool
}

func (r *startsMeanwhile) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite", "", r.dir)
	if err != nil {
		r.t.Error(err)
		return 0, err
	}
	defer st.Close()
	if err := st.MarkRunning(ctx, &store.Instance{ID: "late", Host: "vpn2.example.com", PID: 42, At: time.Now().Unix()}); err != nil {
		r.t.Error(err)
	}
	return copy(p, "restore\n"), nil
}

// A service that starts while the restore waits is seen as the data is
// replaced, and nothing is replaced.
func TestRestoreServiceStartsMeanwhile(t *testing.T) {
	src := t.TempDir()
	startServer(t, src, "laptop")
	file := makeBackup(t, src)
	dst := t.TempDir()
	startServer(t, dst, "phone")
	cli(t, dst)
	key, _, _ := state(t, dst)
	isTerminal = func() bool { return true }
	stdin = &startsMeanwhile{t: t, dir: dst}
	err := runRestore(restoreOptions{passFile: passFile(t, testPass), file: file})
	if err == nil || !strings.Contains(err.Error(), "vpn2.example.com, process 42") || !strings.Contains(err.Error(), "no data was changed") {
		t.Fatalf("restored under a service that started meanwhile: %v", err)
	}
	if gotKey, clients, _ := state(t, dst); clients[0] != "phone" || gotKey != key {
		t.Fatalf("changed: %v", clients)
	}
	if left, _ := filepath.Glob(filepath.Join(dst, "*.restoring")); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}

// Join tokens are void after a restore; workers stay trusted unless
// -rejoin-workers is given.
func TestRestoreWorkers(t *testing.T) {
	src := t.TempDir()
	startServer(t, src, "laptop")
	cli(t, src)
	ctx := context.Background()
	st, err := store.Open(ctx, "sqlite", "", src)
	if err != nil {
		t.Fatal(err)
	}
	joined := &store.Location{Name: "fra", Enabled: true, Settings: "{}", TLSPin: strings.Repeat("a", 64)}
	pending := &store.Location{Name: "ams", Enabled: true, Settings: "{}", JoinHash: strings.Repeat("b", 64), JoinExpires: time.Now().Add(time.Hour).Unix()}
	for _, l := range []*store.Location{joined, pending} {
		if err := st.CreateLocation(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	file := makeBackup(t, src)
	c, err := backup.ReadFile(file, testPass)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range c.Tables["locations"] {
		if row["join_hash"] != "" || row["join_expires"] != json.Number("0") {
			t.Fatalf("a join token was backed up: %v", row)
		}
	}

	restore := func(rejoin bool) (*bytes.Buffer, map[string]*store.Location) {
		t.Helper()
		dst := t.TempDir()
		out := cli(t, dst)
		if err := runRestore(restoreOptions{passFile: passFile(t, testPass), yes: true, file: file, rejoinWorkers: rejoin}); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		st, err := store.Open(ctx, "sqlite", "", dst)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		ls, _ := st.ListLocations(ctx)
		m := map[string]*store.Location{}
		for _, l := range ls {
			m[l.Name] = l
		}
		return out, m
	}
	out, ls := restore(false)
	if ls["fra"].TLSPin != joined.TLSPin || ls["ams"].JoinHash != "" || ls["ams"].JoinExpires != 0 {
		t.Fatalf("restored: %+v %+v", ls["fra"], ls["ams"])
	}
	if !strings.Contains(out.String(), "1 worker(s) joined") || !strings.Contains(out.String(), "the data has locations, but distributed mode is off") {
		t.Fatalf("output: %s", out)
	}
	t.Setenv("WGSUI_CLUSTER_MODE", "main")
	if out, _ := restore(false); strings.Contains(out.String(), "distributed mode is off") {
		t.Fatalf("output of a main server: %s", out)
	}
	out, ls = restore(true)
	if ls["fra"].TLSPin != "" || ls["fra"].Joined() {
		t.Fatalf("worker still trusted: %+v", ls["fra"])
	}
	if !strings.Contains(out.String(), "Every worker (1) will have to join again") {
		t.Fatalf("output: %s", out)
	}
}

// -key-out is not left behind when the restore fails.
func TestRestoreKeyOutCleanedUp(t *testing.T) {
	src := t.TempDir()
	startServer(t, src, "laptop")
	file := makeBackup(t, src)
	for name, tt := range map[string]struct {
		change func(tables map[string][]map[string]any)
		want   string
	}{
		"unknown column": {func(ts map[string][]map[string]any) { ts["clients"][0]["no_such_column"] = "x" }, "nothing was changed"},
		"empty row":      {func(ts map[string][]map[string]any) { ts["clients"] = append(ts["clients"], nil) }, "clients row 2 is empty; nothing was changed"},
		// Refused by the database, once the key files are written.
		"twice the same": {func(ts map[string][]map[string]any) { ts["clients"] = append(ts["clients"], ts["clients"][0]) }, "no data was changed"},
	} {
		c, err := backup.ReadFile(file, testPass)
		if err != nil {
			t.Fatal(err)
		}
		tt.change(c.Tables)
		bad := filepath.Join(t.TempDir(), "bad.wgsbk")
		if err := backup.WriteFile(context.Background(), bad, c, testPass); err != nil {
			t.Fatal(err)
		}
		dst := t.TempDir()
		cli(t, dst)
		keyOut := filepath.Join(t.TempDir(), "restored.key")
		err = runRestore(restoreOptions{passFile: passFile(t, testPass), yes: true, file: bad, keyOut: keyOut})
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := os.Stat(keyOut); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: -key-out left behind: %v", name, err)
		}
		if m, _ := filepath.Glob(filepath.Join(dst, "secret.key*")); len(m) != 0 {
			t.Fatalf("%s: key files left behind: %v", name, m)
		}
	}
}

// A service that starts after an interrupted restore says how to go on, and
// makes no key of its own.
func TestStartAfterInterruptedRestore(t *testing.T) {
	t.Setenv("WGSUI_FIREWALL_BACKEND", "none")
	t.Setenv("WGSUI_LISTEN", "127.0.0.1:0")
	for _, between := range []bool{false, true} {
		dir := t.TempDir()
		right := startServer(t, dir, "laptop")
		key := filepath.Join(dir, "secret.key")
		if err := os.Rename(key, key+".restoring"); err != nil {
			t.Fatal(err)
		}
		if !between { // the renames had not begun
			if err := writeKey(key, bytes.Repeat([]byte{1}, 32)); err != nil {
				t.Fatal(err)
			}
		}
		err := run("")
		if err == nil || !strings.Contains(err.Error(), "has the data of its backup already") || !strings.Contains(err.Error(), "move that file to "+key) {
			t.Fatalf("between the renames %t: %v", between, err)
		}
		if _, err := os.Stat(key); between && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a key was made: %v", err)
		}
		// As it says.
		if err := os.Rename(key+".restoring", key); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load("")
		if err != nil {
			t.Fatal(err)
		}
		initService(t, cfg, right).Close()
	}

	// Interrupted before it had stored anything: moving the key would start
	// a new server.
	for name, prepare := range map[string]func(dir string){
		"no database": func(string) {},
		"empty database": func(dir string) {
			st, err := store.Open(context.Background(), "sqlite", "", dir)
			if err != nil {
				t.Fatal(err)
			}
			st.Close()
		},
	} {
		dir := t.TempDir()
		cli(t, dir)
		prepare(dir)
		key := filepath.Join(dir, "secret.key")
		if err := writeKey(key+".restoring", bytes.Repeat([]byte{1}, 32)); err != nil {
			t.Fatal(err)
		}
		if err := run(""); err == nil || !strings.Contains(err.Error(), "restore again") || strings.Contains(err.Error(), "move that file") {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(key); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: a key was made: %v", name, err)
		}
	}

	// A key that does not decrypt the data either is not advised.
	dir := t.TempDir()
	startServer(t, dir, "laptop")
	cli(t, dir)
	key := filepath.Join(dir, "secret.key")
	if err := writeKey(key+".restoring", bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(key, key+".elsewhere"); err != nil {
		t.Fatal(err)
	}
	if err := writeKey(key, bytes.Repeat([]byte{2}, 32)); err != nil {
		t.Fatal(err)
	}
	if err := run(""); !errors.Is(err, core.ErrWrongKey) || strings.Contains(err.Error(), "a restore was interrupted") {
		t.Errorf("another key: %v", err)
	}
	// With a configured key, the service has not seen the file.
	t.Setenv("WGSUI_SECRET_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)))
	if err := run(""); !errors.Is(err, core.ErrWrongKey) || !strings.Contains(err.Error(), "-key-out") {
		t.Errorf("a configured key: %v", err)
	}
}

// A server that has data is not given a new key, which would look like the one
// that it needs.
func TestKeyMissing(t *testing.T) {
	dir := t.TempDir()
	startServer(t, dir, "laptop")
	cli(t, dir)
	key := filepath.Join(dir, "secret.key")
	if err := os.Rename(key, key+".elsewhere"); err != nil {
		t.Fatal(err)
	}
	if err := run(""); err == nil || errors.Is(err, core.ErrWrongKey) || !strings.Contains(err.Error(), "needs its key") || !strings.Contains(err.Error(), key) {
		t.Errorf("no key: %v", err)
	}
	if _, err := os.Lstat(key); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a key was made: %v", err)
	}

	// Nor while the database cannot be asked.
	t.Setenv("WGSUI_DB_DRIVER", "postgres")
	t.Setenv("WGSUI_DB_DSN", "postgres://wgsui:wgsui@127.0.0.1:1/wgsui?sslmode=disable&connect_timeout=2")
	if err := run(""); err == nil || strings.Contains(err.Error(), "secret key") {
		t.Errorf("without a database: %v", err)
	}
	if _, err := os.Lstat(key); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a key was made while the database did not answer: %v", err)
	}

	// A first start makes one, also when the database is there but empty.
	for name, prepare := range map[string]bool{"no database": false, "empty database": true} {
		dir := t.TempDir()
		cli(t, dir)
		if prepare {
			st, err := store.Open(context.Background(), "sqlite", "", dir)
			if err != nil {
				t.Fatal(err)
			}
			st.Close()
		}
		cfg, err := config.Load("")
		if err != nil {
			t.Fatal(err)
		}
		if has, err := hasData(context.Background(), cfg); has || err != nil {
			t.Errorf("%s: %v, %v", name, has, err)
		}
	}
}

// A worker that joined is not given a new key either, and stops by itself also
// with a damaged one: it disconnects its clients.
func TestWorkerKeyMissing(t *testing.T) {
	dir := t.TempDir()
	cli(t, dir)
	t.Setenv("WGSUI_CLUSTER_MODE", "worker")
	t.Setenv("WGSUI_LISTEN", "127.0.0.1:0")
	log := func(f func()) string {
		t.Helper()
		old := os.Stdout
		defer func() { os.Stdout = old }()
		out, err := os.Create(filepath.Join(t.TempDir(), "log"))
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = out
		f()
		b, _ := os.ReadFile(out.Name())
		return string(b)
	}
	state, key := filepath.Join(dir, cluster.StateFile), filepath.Join(dir, "secret.key")
	if err := os.WriteFile(state, []byte("sealed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, damaged := range []bool{false, true} {
		if damaged {
			if err := os.WriteFile(key, []byte("not a key\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var err error
		s := log(func() { err = run("") })
		if err == nil || !strings.Contains(err.Error(), "secret key") || !strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "there is no") == damaged {
			t.Errorf("damaged %v: %v", damaged, err)
		}
		if !strings.Contains(s, "the worker stops; its clients were disconnected") {
			t.Errorf("damaged %v: the clients stay connected: %s", damaged, s)
		}
		if _, err := os.Lstat(key); !damaged && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a key was made: %v", err)
		}
	}
	// The same for a file that is configured, and is missing, no file or empty.
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{filepath.Join(dir, "elsewhere"), t.TempDir(), empty} {
		t.Setenv("WGSUI_SECRET_KEY_FILE", file)
		var err error
		s := log(func() { err = run("") })
		if err == nil || !strings.Contains(err.Error(), "secret key") || !strings.Contains(err.Error(), file) || !strings.Contains(s, "the worker stops; its clients were disconnected") {
			t.Errorf("%s: %v: %s", file, err, s)
		}
	}
	// Before it joined too: no key is made in the place of a file that
	// somebody else provides.
	if err := os.Remove(state); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "elsewhere")
	t.Setenv("WGSUI_SECRET_KEY_FILE", file)
	var err error
	log(func() { err = run("") })
	if _, serr := os.Lstat(file); err == nil || !strings.Contains(err.Error(), file) || !errors.Is(serr, os.ErrNotExist) {
		t.Errorf("before it joined: %v, %v", err, serr)
	}
}

// The file of the first administrator's password can be deleted once there is
// an account, and is asked for before.
func TestAdminPasswordFileGone(t *testing.T) {
	dir := t.TempDir()
	cli(t, dir)
	os.Unsetenv("WGSUI_ADMIN_PASSWORD")
	file := filepath.Join(dir, "admin")
	t.Setenv("WGSUI_ADMIN_PASSWORD_FILE", file)
	t.Setenv("WGSUI_FIREWALL_BACKEND", "none")
	t.Setenv("WGSUI_LISTEN", "127.0.0.1:1:1") // refused last, so that run returns
	if err := run(""); err == nil || !strings.Contains(err.Error(), "first administrator") || !strings.Contains(err.Error(), file) {
		t.Fatalf("a first start without the password: %v", err)
	}
	if err := os.WriteFile(file, []byte("Shot-Test-Pass-2026!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"first start", "without the file"} {
		if err := run(""); err == nil || strings.Contains(err.Error(), "administrator") || strings.Contains(err.Error(), file) {
			t.Errorf("%s: %v", name, err)
		}
		os.Remove(file)
	}
}

// A backup without the server's private key, or with something else in its
// place, is refused: the service would not start, or nobody could connect.
func TestRestoreWithoutServerKey(t *testing.T) {
	src := t.TempDir()
	startServer(t, src, "laptop")
	file := makeBackup(t, src)
	for want, change := range map[string]func(c *backup.Contents, row map[string]any){
		"incomplete": func(_ *backup.Contents, row map[string]any) { row["name"] = "other" },
		"damaged":    func(_ *backup.Contents, row map[string]any) { row["val"] = "" },
		"is damaged": func(c *backup.Contents, row map[string]any) {
			box, err := secure.NewBox(c.MasterKey)
			if err != nil {
				t.Fatal(err)
			}
			if row["val"], err = box.SealString("no key", "server:private_key"); err != nil {
				t.Fatal(err)
			}
		},
	} {
		c, err := backup.ReadFile(file, testPass)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range c.Tables["app_settings"] {
			if row["name"] == "server_private_key" {
				change(c, row)
			}
		}
		bad := filepath.Join(t.TempDir(), "bad.wgsbk")
		if err := backup.WriteFile(context.Background(), bad, c, testPass); err != nil {
			t.Fatal(err)
		}
		dst := t.TempDir()
		cli(t, dst)
		if err := runRestore(restoreOptions{passFile: passFile(t, testPass), yes: true, file: bad}); err == nil || !strings.Contains(err.Error(), want) {
			t.Error(err)
		}
		if left, err := os.ReadDir(dst); err != nil || len(left) > 1 { // the lock
			t.Errorf("%v, %v", left, err)
		}
	}
}

// A restore that stops before replacing anything removes the -key-out file
// it wrote, and keeps the key that an interrupted restore left: it can be
// the only one of the data that is there.
func TestRestoreKeyOutRemovedOnFailure(t *testing.T) {
	src := t.TempDir()
	startServer(t, src, "laptop")
	file := makeBackup(t, src)
	c, err := backup.ReadFile(file, testPass)
	if err != nil {
		t.Fatal(err)
	}
	// Refused by the database, once the key files are written.
	c.Tables["clients"] = append(c.Tables["clients"], c.Tables["clients"][0])
	bad := filepath.Join(t.TempDir(), "bad.wgsbk")
	if err := backup.WriteFile(context.Background(), bad, c, testPass); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	startServer(t, dst, "phone")
	cli(t, dst)
	left := filepath.Join(dst, "secret.key.restoring")
	if err := writeKey(left, bytes.Repeat([]byte{3}, 32)); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(left)
	keyOut := filepath.Join(t.TempDir(), "restored.key")
	o := restoreOptions{passFile: passFile(t, testPass), yes: true, file: bad, keyOut: keyOut}
	if err := runRestore(o); err == nil || !strings.Contains(err.Error(), "no data was changed") {
		t.Fatalf("restore: %v", err)
	}
	if _, err := os.Lstat(keyOut); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("-key-out left behind: %v", err)
	}
	if after, _ := os.ReadFile(left); !bytes.Equal(before, after) {
		t.Fatalf("the key left by an interrupted restore: %q", after)
	}
	if m, _ := filepath.Glob(left + "-*"); len(m) != 0 {
		t.Fatalf("left behind: %v", m)
	}
	if _, clients, _ := state(t, dst); clients[0] != "phone" {
		t.Fatalf("changed: %v", clients)
	}
	// One that replaces the data needs it no more.
	o.file = file
	if err := runRestore(o); err != nil {
		t.Fatal(err)
	}
	if m, _ := filepath.Glob(left + "*"); len(m) != 0 {
		t.Fatalf("left behind: %v", m)
	}
	// "Run the restore again": the file with the same key is no obstacle, and
	// one with something else is.
	if err := runRestore(o); err != nil {
		t.Fatalf("again: %v", err)
	}
	if err := os.WriteFile(keyOut, []byte("notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runRestore(o); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("over another file: %v", err)
	}
	if b, _ := os.ReadFile(keyOut); string(b) != "notes\n" {
		t.Fatalf("%q", b)
	}
}

// A service whose key does not decrypt the data names the one that a restore
// kept, when that does: the power failed before the restored data was on the
// disk, or an older copy of the database was put back.
func TestStartWithKeptKey(t *testing.T) {
	t.Setenv("WGSUI_FIREWALL_BACKEND", "none")
	t.Setenv("WGSUI_LISTEN", "127.0.0.1:0")
	dir := t.TempDir()
	right := startServer(t, dir, "laptop")
	key := filepath.Join(dir, "secret.key")
	kept := key + ".replaced-20261225-100000"
	if err := os.Rename(key, kept); err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{key, key + ".replaced-20261224-100000", key + ".restoring"} {
		if err := writeKey(name, bytes.Repeat([]byte{byte(i + 1)}, 32)); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := run(""); err == nil || !strings.Contains(err.Error(), "kept as "+kept+": move that file to "+key) {
			t.Fatal(err)
		}
		if err := os.Remove(key); err != nil && !errors.Is(err, os.ErrNotExist) { // and without any
			t.Fatal(err)
		}
	}
	if err := os.Rename(kept, key); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	initService(t, cfg, right).Close()
}

// What the commands record goes to the log server too, but never to
// standard output, which may be the backup.
func TestCommandsForwardAudit(t *testing.T) {
	src := t.TempDir()
	startServer(t, src, "laptop")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan string, 2)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			b, _ := io.ReadAll(c)
			c.Close()
			got <- string(b)
		}
	}()
	next := func(action string) {
		t.Helper()
		select {
		case s := <-got:
			if !strings.Contains(s, action) {
				t.Errorf("forwarded %q, want %s", s, action)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s was not forwarded", action)
		}
	}
	forward := func(to string) { t.Setenv("WGSUI_AUDIT_FORWARD", to) }
	create := func(out string) {
		t.Helper()
		if err := runBackup("", passFile(t, testPass), out); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(t.TempDir(), "server.wgsbk")
	forward("tcp://" + l.Addr().String())
	create(file)
	next("backup.created")
	out := cli(t, t.TempDir())
	forward("tcp://" + l.Addr().String())
	if err := runRestore(restoreOptions{passFile: passFile(t, testPass), yes: true, file: file}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	next("backup.restored")

	// A log server that is away is no reason to fail.
	l.Close()
	cli(t, src)
	forward("tcp://" + l.Addr().String())
	create(filepath.Join(t.TempDir(), "b.wgsbk"))

	forward("stdout")
	var b bytes.Buffer
	stdout = &b
	create("-")
	if bytes.Contains(b.Bytes(), []byte("backup.created")) {
		t.Error("an entry is in the backup")
	}
}

// olderDatabase makes the database in dir one of schema version 11 (0.11.0
// and before) again, runs exec on it and returns the version it has.
func olderDatabase(t *testing.T, dir string, exec ...string) {
	t.Helper()
	schemaOf(t, dir, append([]string{`DROP TABLE bandwidth_usage`, `ALTER TABLE clients DROP COLUMN owned_from`, `DELETE FROM schema_migrations WHERE version = 15`,
		`ALTER TABLE clients DROP COLUMN bandwidth`,
		`ALTER TABLE app_users DROP COLUMN bandwidth`, `ALTER TABLE group_policies DROP COLUMN client_bandwidth`,
		`ALTER TABLE group_policies DROP COLUMN member_bandwidth`, `ALTER TABLE client_activity DROP COLUMN server`, `DELETE FROM schema_migrations WHERE version = 14`,
		`DROP TABLE watched_days`, `ALTER TABLE clients DROP COLUMN keep_without_owner`,
		`ALTER TABLE clients DROP COLUMN keep_unused`, `ALTER TABLE clients DROP COLUMN idle_from`, `ALTER TABLE clients DROP COLUMN idle_noted`,
		`DELETE FROM schema_migrations WHERE version = 13`, `DROP INDEX idx_client_connections_network`, `ALTER TABLE alerts DROP COLUMN server`,
		`ALTER TABLE alerts DROP COLUMN host`, `ALTER TABLE clients DROP COLUMN handed_at`, `DELETE FROM schema_migrations WHERE version = 12`}, exec...)...)
}

func schemaOf(t *testing.T, dir string, exec ...string) (v int64) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "wireguard-simpleui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range exec {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if err := db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// A restore that is cancelled or refused changes nothing, not even the
// schema: the service of an earlier version could not start any more.
func TestRestoreKeepsOlderDatabase(t *testing.T) {
	dir := t.TempDir()
	startServer(t, dir, "laptop")
	file := makeBackup(t, dir)
	olderDatabase(t, dir)

	out := cli(t, dir)
	isTerminal = func() bool { return true }
	stdin = strings.NewReader("no\n")
	if err := runRestore(restoreOptions{passFile: passFile(t, testPass), file: file}); err == nil {
		t.Fatal("not cancelled")
	}
	if !strings.Contains(out.String(), "earlier version") || !strings.Contains(out.String(), "ALL its data") {
		t.Errorf("the prompt does not tell of the upgrade:\n%s", out)
	}
	if v := schemaOf(t, dir); v != 11 {
		t.Errorf("a cancelled restore upgraded the schema to version %d", v)
	}

	schemaOf(t, dir, `INSERT INTO app_settings (name, val) VALUES ('instance:x', '{"host":"vpn3.example.com","pid":7,"at":`+strconv.FormatInt(time.Now().Unix(), 10)+`}')`)
	cli(t, dir)
	if err := runRestore(restoreOptions{passFile: passFile(t, testPass), file: file, yes: true}); err == nil || !strings.Contains(err.Error(), "vpn3.example.com") {
		t.Errorf("a server runs: %v", err)
	}
	if v := schemaOf(t, dir); v != 11 {
		t.Errorf("a refused restore upgraded the schema to version %d", v)
	}

	// Confirmed, it is upgraded, saved and replaced.
	schemaOf(t, dir, `DELETE FROM app_settings WHERE name = 'instance:x'`, `UPDATE clients SET name = 'renamed'`)
	out = cli(t, dir)
	if err := runRestore(restoreOptions{passFile: passFile(t, testPass), file: file, yes: true}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if v := schemaOf(t, dir); v != store.SchemaVersion() {
		t.Errorf("schema version %d", v)
	}
	copies, err := filepath.Glob(filepath.Join(dir, "backups", "wireguard-simpleui-before-restore-*"))
	if err != nil || len(copies) != 1 {
		t.Fatalf("copies: %v %v\n%s", copies, err, out)
	}
	c, err := backup.ReadFile(copies[0], testPass)
	if err != nil || len(c.Tables["clients"]) != 1 || c.Tables["clients"][0]["name"] != "renamed" {
		t.Errorf("the copy: %v %v", c, err)
	}
	st, err := store.Open(context.Background(), "sqlite", "", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if cs, err := st.ListClients(context.Background(), store.ClientScope{All: true}); err != nil || len(cs) != 1 || cs[0].Name != "laptop" {
		t.Errorf("restored clients: %v %v", cs, err)
	}
}

// A database of a later version is not touched, and a new server gets none
// until the restore is confirmed.
func TestRestoreLaterOrNoDatabase(t *testing.T) {
	dir := t.TempDir()
	startServer(t, dir, "laptop")
	file := makeBackup(t, dir)
	later := store.SchemaVersion() + 1
	schemaOf(t, dir, fmt.Sprintf(`INSERT INTO schema_migrations (version) VALUES (%d)`, later))
	cli(t, dir)
	if err := runRestore(restoreOptions{passFile: passFile(t, testPass), file: file, yes: true}); err == nil || !strings.Contains(err.Error(), "newer version") {
		t.Errorf("a database of a later version: %v", err)
	}

	dir = t.TempDir()
	cli(t, dir)
	isTerminal = func() bool { return true }
	stdin = strings.NewReader("no\n")
	if err := runRestore(restoreOptions{passFile: passFile(t, testPass), file: file}); err == nil {
		t.Error("not cancelled")
	}
	if _, err := os.Stat(filepath.Join(dir, "wireguard-simpleui.db")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a cancelled restore made a database: %v", err)
	}
}

// What keeps the data of an earlier version from being saved is found before
// its database is upgraded; what cannot be found before says that it was.
func TestRestoreChecksOlderDatabase(t *testing.T) {
	dir := t.TempDir()
	startServer(t, dir, "laptop")
	file := makeBackup(t, dir)
	olderDatabase(t, dir)
	backups := filepath.Join(dir, "backups")
	keyFile := filepath.Join(dir, "secret.key")
	key, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	keyOut := ""
	refused := func(what, want string, schema int64) {
		t.Helper()
		out := cli(t, dir)
		err := runRestore(restoreOptions{passFile: passFile(t, testPass), file: file, yes: true, keyOut: keyOut})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v\n%s", what, err, out)
		}
		if strings.Contains(fmt.Sprint(err), "was upgraded") != (schema != 11) {
			t.Errorf("%s: %v", what, err)
		}
		if v := schemaOf(t, dir); v != schema {
			t.Errorf("%s: the schema has version %d", what, v)
		}
	}

	other := make([]byte, 32)
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(other)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	refused("another key", "does not decrypt", 11)
	if err := os.WriteFile(keyFile, key, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.RemoveAll(backups); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backups, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	refused("no backup folder", "cannot be saved first", 11)
	if err := os.Remove(backups); err != nil {
		t.Fatal(err)
	}

	keyOut = filepath.Join(dir, "missing", "key")
	refused("the key cannot be written", "-key-out", store.SchemaVersion())
	if copies, err := filepath.Glob(filepath.Join(backups, "*before-restore*")); err != nil || len(copies) != 1 {
		t.Errorf("copies of the data: %q, %v", copies, err)
	}

	// The check of a folder leaves nothing behind.
	if err := os.MkdirAll(filepath.Join(dir, "none"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkFolder(filepath.Join(dir, "none", "a", "b")); err != nil {
		t.Error(err)
	}
	if err := checkFolder(filepath.Join(dir, "none")); err != nil {
		t.Error(err)
	}
	if left, err := filepath.Glob(filepath.Join(dir, "none", "*", "*")); err != nil || len(left) != 0 {
		t.Errorf("left behind: %q, %v", left, err)
	}
}

// The log names the servers that may still use a database that is upgraded.
func TestWarnUpgrade(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dir
	var out strings.Builder
	log := slog.New(slog.NewTextHandler(&out, nil))
	warnUpgrade(ctx, cfg, log)
	if _, err := os.Stat(filepath.Join(dir, "wireguard-simpleui.db")); err == nil || out.Len() > 0 {
		t.Fatal("made a database", out.String())
	}
	st, err := store.Open(ctx, "sqlite", "", dir)
	if err != nil {
		t.Fatal(err)
	}
	self, space := core.Here()
	for _, in := range []*store.Instance{{ID: "a", Host: "vpn2", PID: 7, At: 1e9}, {ID: "b", Host: self, PID: 1 << 30, Space: space, At: 1e9}} {
		if err := st.MarkRunning(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	warnUpgrade(ctx, cfg, log)
	if out.Len() > 0 {
		t.Error("nothing is upgraded:", out.String())
	}
	schemaOf(t, dir, fmt.Sprintf("DELETE FROM schema_migrations WHERE version = %d", store.SchemaVersion()))
	warnUpgrade(ctx, cfg, log)
	if s := out.String(); !strings.Contains(s, "host=vpn2 pid=7 last_seen=2001-09-09") || strings.Count(s, "another server recorded") != 1 {
		t.Error(s)
	}
}
