package core

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/backup"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

const backupPass = "scheduled passphrase"

func backupService(t *testing.T) *Service {
	t.Helper()
	master := secure.RandomBytes(secure.MasterKeySize)
	box, err := secure.NewBox(master)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.WireGuard.Implementation = "mock"
	cfg.Bootstrap.AdminPassword = "Shot-Test-Pass-2026!"
	cfg.Backup.Passphrase = backupPass
	cfg.Backup.Dir = filepath.Join(t.TempDir(), "backups")
	cfg.Backup.Keep = 3
	svc := &Service{Cfg: cfg, Store: storetest.Open(t), Box: box, Master: master, Version: "test", Log: slog.New(slog.DiscardHandler)}
	if err := svc.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	return svc
}

func auditActions(t *testing.T, svc *Service) []string {
	t.Helper()
	entries, _, err := svc.Store.ListAudit(context.Background(), "backup.", 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Action)
	}
	return out
}

func TestScheduledBackups(t *testing.T) {
	ctx := context.Background()
	svc := backupService(t)
	start := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)

	svc.scheduledBackup(ctx, start)
	files, err := backup.List(svc.Cfg.Backup.Dir, time.Now())
	if err != nil || len(files) != 1 || files[0].Mode().Perm() != 0o600 {
		t.Fatalf("first backup: %v %v", files, err)
	}
	if fi, err := os.Stat(svc.Cfg.Backup.Dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("backup dir: %v %v", fi, err)
	}
	c, err := backup.ReadFile(filepath.Join(svc.Cfg.Backup.Dir, files[0].Name()), backupPass)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckBackupKey(&c.Dump, c.MasterKey); err != nil || len(c.Tables["app_users"]) != 1 || !c.CreatedAt.Equal(start) {
		t.Fatalf("contents: %v, %d users, %v", err, len(c.Tables["app_users"]), c.CreatedAt)
	}

	// Not again before the interval is up (with a few minutes of slack).
	for _, d := range []time.Duration{time.Minute, time.Hour, 23 * time.Hour} {
		svc.scheduledBackup(ctx, start.Add(d))
	}
	if files, _ := backup.List(svc.Cfg.Backup.Dir, time.Now()); len(files) != 1 {
		t.Fatalf("backed up early: %d files", len(files))
	}
	svc.scheduledBackup(ctx, start.Add(24*time.Hour-4*time.Minute))
	if files, _ := backup.List(svc.Cfg.Backup.Dir, time.Now()); len(files) != 2 {
		t.Fatalf("second backup: %d files", len(files))
	}

	// Older backups beyond the number to keep are removed; other files are not.
	keepMe := filepath.Join(svc.Cfg.Backup.Dir, "manual.wgsbk")
	os.WriteFile(keepMe, nil, 0o600)
	for day := 2; day <= 5; day++ {
		svc.scheduledBackup(ctx, start.Add(time.Duration(day)*24*time.Hour))
	}
	files, _ = backup.List(svc.Cfg.Backup.Dir, time.Now())
	if len(files) != 3 || files[0].Name() != backup.FileName(start.Add(5*24*time.Hour)) {
		t.Fatalf("kept %d, newest %s", len(files), files[0].Name())
	}
	if _, err := os.Stat(keepMe); err != nil {
		t.Fatal("removed a file that is not a scheduled backup")
	}
	if got := auditActions(t, svc); len(got) != 6 || got[0] != "backup.created" {
		t.Fatalf("audit: %v", got)
	}
	st := svc.BackupStatus()
	if !st.Enabled || st.Count != 3 || !st.Last.Equal(start.Add(5*24*time.Hour)) || st.LastSize == 0 || st.Err != "" {
		t.Fatalf("status: %+v", st)
	}
}

// A backup dated in the future neither stops scheduled backups nor makes
// them remove real ones; a backup directory made by someone else keeps its
// permissions.
func TestScheduledBackupsFutureAndShared(t *testing.T) {
	ctx := context.Background()
	svc := backupService(t)
	dir := svc.Cfg.Backup.Dir
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	future := filepath.Join(dir, backup.FileName(start.AddDate(10, 0, 0)))
	if err := os.WriteFile(future, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for day := 0; day < 5; day++ {
		svc.scheduledBackup(ctx, start.Add(time.Duration(day)*24*time.Hour))
	}
	files, _ := backup.List(dir, start.Add(4*24*time.Hour))
	if len(files) != 3 || files[0].Name() != backup.FileName(start.Add(4*24*time.Hour)) {
		t.Fatalf("kept %d backups", len(files))
	}
	if _, err := os.Stat(future); err != nil {
		t.Fatalf("the future backup was removed: %v", err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o750 {
		t.Fatalf("backup dir: %v %v", fi.Mode(), err)
	}
}

func TestScheduledBackupsOff(t *testing.T) {
	svc := backupService(t)
	svc.Cfg.Backup.Passphrase = ""
	svc.scheduledBackup(context.Background(), time.Now())
	if _, err := os.Stat(svc.Cfg.Backup.Dir); !os.IsNotExist(err) {
		t.Fatalf("backup without a passphrase: %v", err)
	}
	if st := svc.BackupStatus(); st.Enabled || st.Count != 0 {
		t.Fatalf("status: %+v", st)
	}
}

func TestScheduledBackupFailure(t *testing.T) {
	ctx := context.Background()
	svc := backupService(t)
	// A file where the directory should be.
	if err := os.WriteFile(svc.Cfg.Backup.Dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	svc.scheduledBackup(ctx, now)
	st := svc.BackupStatus()
	if st.Err == "" || !st.ErrAt.Equal(now) {
		t.Fatalf("status: %+v", st)
	}
	// Retried after an hour, and reported in the audit log once.
	svc.scheduledBackup(ctx, now.Add(30*time.Minute))
	if st := svc.BackupStatus(); !st.ErrAt.Equal(now) {
		t.Fatalf("retried too soon: %+v", st)
	}
	svc.scheduledBackup(ctx, now.Add(time.Hour))
	if st := svc.BackupStatus(); !st.ErrAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("not retried: %+v", st)
	}
	if got := auditActions(t, svc); len(got) != 1 || got[0] != "backup.failed" {
		t.Fatalf("audit: %v", got)
	}
	os.Remove(svc.Cfg.Backup.Dir)
	svc.scheduledBackup(ctx, now.Add(2*time.Hour))
	if st := svc.BackupStatus(); st.Err != "" || st.Count != 1 {
		t.Fatalf("after recovery: %+v", st)
	}
}

// A backup is refused when the key does not decrypt the data.
func TestMakeBackupChecksKey(t *testing.T) {
	ctx := context.Background()
	svc := backupService(t)
	if _, err := MakeBackup(ctx, svc.Store, svc.Master, "test"); err != nil {
		t.Fatal(err)
	}
	_, err := MakeBackup(ctx, svc.Store, secure.RandomBytes(secure.MasterKeySize), "test")
	if err == nil || !strings.Contains(err.Error(), "does not decrypt") {
		t.Fatalf("wrong key: %v", err)
	}
	if err := CheckBackupKey(&store.Dump{Tables: map[string][]map[string]any{}}, svc.Master); err != nil {
		t.Fatalf("empty dump: %v", err)
	}
}
