package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/backup"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

const backupPass = "scheduled passphrase"

func backupService(t *testing.T) *Service {
	t.Helper()
	return serviceWith(t, storetest.Open(t))
}

func serviceWith(t *testing.T, st *store.Store) *Service {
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
	svc := &Service{Cfg: cfg, Store: st, Box: box, Master: master, Version: "test", Log: slog.New(slog.DiscardHandler)}
	if err := svc.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	return svc
}

func auditActions(t *testing.T, svc *Service) []string {
	t.Helper()
	entries, _, err := svc.Store.ListAudit(context.Background(), store.AuditFilter{Query: "backup."}, 100, 0)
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
	if newest, _ := backup.FileTime(files[0].Name()); len(files) != 3 || !newest.Equal(start.Add(5*24*time.Hour)) {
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
	if newest, _ := backup.FileTime(files[0].Name()); len(files) != 3 || !newest.Equal(start.Add(4*24*time.Hour)) {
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

// A backup directory that does not answer counts as a failed backup, until it
// answers again.
func TestBackupHangs(t *testing.T) {
	svc := backupService(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	svc.backups.running.Lock() // it gets no further
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		svc.watchBackups(ctx, time.Hour, 20*time.Millisecond)
	}()
	wait := func(what string, ok func(BackupStatus) bool) {
		t.Helper()
		for start := time.Now(); !ok(svc.BackupStatus()); time.Sleep(5 * time.Millisecond) {
			if time.Since(start) > 30*time.Second {
				t.Fatalf("%s: %+v", what, svc.BackupStatus())
			}
		}
	}
	wait("hangs", func(st BackupStatus) bool { return strings.Contains(st.Err, "does not come to an end") })
	wait("recorded", func(BackupStatus) bool { return slices.Equal(auditActions(t, svc), []string{"backup.failed"}) })
	svc.backups.running.Unlock()
	wait("answers", func(st BackupStatus) bool { return st.Err == "" && st.Count == 1 })
	cancel()
	select {
	case <-ended:
	case <-time.After(30 * time.Second):
		t.Fatal("still running")
	}
	// It does not wait for a directory that hangs when the service stops.
	svc = backupService(t)
	svc.backups.running.Lock()
	defer svc.backups.running.Unlock()
	ctx, cancel = context.WithCancel(t.Context())
	cancel()
	svc.watchBackups(ctx, time.Hour, time.Hour)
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

// Files planted in a shared backup directory under the names the next
// scheduled backups would have taken before 0.7.3 do not stop them: the
// names have a random part.
func TestScheduledBackupsNamesNotPredictable(t *testing.T) {
	ctx := context.Background()
	svc := backupService(t)
	dir := svc.Cfg.Backup.Dir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	for _, d := range []time.Duration{-time.Second, 0, time.Second} {
		old := "wireguard-simpleui-backup-" + start.Add(d).Format("20060102-150405") + backup.Ext
		if err := os.WriteFile(filepath.Join(dir, old), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	svc.scheduledBackup(ctx, start)
	if files, _ := backup.List(dir, start); len(files) != 1 {
		t.Fatalf("%d backups written; status: %q", len(files), svc.BackupStatus().Err)
	}
}

// A hard link to a file of the service's user is not one of its backups:
// it neither stops the next scheduled backup nor makes Prune remove real
// ones.
func TestScheduledBackupsIgnoreHardLinks(t *testing.T) {
	ctx := context.Background()
	svc := backupService(t)
	svc.Cfg.Backup.Keep = 2
	dir := svc.Cfg.Backup.Dir
	start := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	day1, day2 := start.Add(24*time.Hour), start.Add(48*time.Hour)
	svc.scheduledBackup(ctx, start)
	svc.scheduledBackup(ctx, day1)
	real, _ := backup.List(dir, day1)
	if len(real) != 2 {
		t.Fatalf("%d backups", len(real))
	}
	victim := filepath.Join(t.TempDir(), "secret.key")
	if err := os.WriteFile(victim, []byte("key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{day1.Add(time.Minute), day1.Add(2 * time.Minute), day2.Add(50 * time.Minute)} {
		if err := os.Link(victim, filepath.Join(dir, backup.FileName(at))); err != nil {
			t.Fatal(err)
		}
	}
	svc.scheduledBackup(ctx, day2)
	files, _ := backup.List(dir, day2)
	if newest, _ := backup.FileTime(files[0].Name()); len(files) != 2 || !newest.Equal(day2) {
		t.Fatalf("%d backups, the newest %s", len(files), files[0].Name())
	}
	if files[1].Name() != real[0].Name() {
		t.Fatalf("the day-1 backup %s is not kept: %s", real[0].Name(), files[1].Name())
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatal(err)
	}
}

// Links made elsewhere to the service's backups do not hide them: they are
// written once per interval and pruned to the number to keep. A backup that
// is hidden all the same is not written again at every check.
func TestScheduledBackupsWithLinksElsewhere(t *testing.T) {
	ctx := context.Background()
	svc := backupService(t)
	svc.Cfg.Backup.Keep = 2
	dir := svc.Cfg.Backup.Dir
	elsewhere := t.TempDir()
	start := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	linkAll := func(tag string) {
		entries, _ := os.ReadDir(dir)
		for i, e := range entries {
			_ = os.Link(filepath.Join(dir, e.Name()), filepath.Join(elsewhere, fmt.Sprintf("%s-%d", tag, i)))
		}
	}
	for day := range 4 {
		for tick := range 12 { // an hour of checks
			now := start.Add(time.Duration(day)*24*time.Hour + time.Duration(tick)*5*time.Minute)
			svc.scheduledBackup(ctx, now)
			linkAll(fmt.Sprintf("%d-%d", day, tick))
		}
	}
	entries, _ := os.ReadDir(dir)
	if st := svc.BackupStatus(); len(entries) != 2 || st.Count != 2 || !st.Last.Equal(start.Add(72*time.Hour)) {
		t.Fatalf("%d files, status %+v", len(entries), st)
	}

	// Hide the newest: it reads as last written before its name.
	newest := filepath.Join(dir, entries[len(entries)-1].Name())
	old := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(newest, old, old); err != nil {
		t.Fatal(err)
	}
	if ignored, _ := backup.Ignored(dir); len(ignored) != 1 {
		t.Fatalf("ignored: %v", ignored)
	}
	for tick := range 12 {
		svc.scheduledBackup(ctx, start.Add(72*time.Hour+time.Duration(12+tick)*5*time.Minute))
	}
	if after, _ := os.ReadDir(dir); len(after) != 2 {
		t.Fatalf("%d files after the newest was hidden", len(after))
	}
	if st := svc.BackupStatus(); !st.Last.Equal(start.Add(72 * time.Hour)) {
		t.Fatalf("status: %+v", st)
	}
}

// Each run of the regular deletions leaves nothing in SQLite's log.
func TestPurgeEmptiesLog(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, "sqlite", "", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := serviceWith(t, st)
	size := func() int64 {
		fi, err := os.Stat(filepath.Join(dir, "wireguard-simpleui.db-wal"))
		if err != nil {
			t.Fatal(err)
		}
		return fi.Size()
	}
	if size() == 0 {
		t.Fatal("nothing in the log")
	}
	if svc.purge(ctx); size() != 0 {
		t.Errorf("%d bytes left in the log", size())
	}
}

// When the process was killed while it wrote a backup, the next start does
// not do the same at once, and says so.
func TestBackupInterrupted(t *testing.T) {
	ctx := t.Context()
	svc := backupService(t)
	dir := svc.Cfg.Backup.Dir
	now := time.Now()
	left := filepath.Join(dir, strings.TrimSuffix(secure.UnfinishedName(backup.FileName(now)), "*")+"1")
	if err := errors.Join(os.MkdirAll(dir, 0o700), os.WriteFile(left, []byte("WG"), 0o600)); err != nil {
		t.Fatal(err)
	}
	backups := func() int {
		t.Helper()
		files, err := backup.List(dir, now)
		if err != nil {
			t.Fatal(err)
		}
		return len(files)
	}
	for range 3 {
		svc.scheduledBackup(ctx, now)
	}
	if st := svc.BackupStatus(); backups() != 0 || st.Err == "" || !slices.Equal(auditActions(t, svc), []string{"backup.failed"}) {
		t.Errorf("%d backups, %+v, %v", backups(), st, auditActions(t, svc))
	}
	ago := now.Add(-61 * time.Minute)
	if err := os.Chtimes(left, ago, ago); err != nil {
		t.Fatal(err)
	}
	svc.backups.errAt = ago
	svc.scheduledBackup(ctx, now)
	if _, err := os.Stat(left); backups() != 1 || svc.BackupStatus().Err != "" || !os.IsNotExist(err) {
		t.Errorf("%d backups, %+v, %v", backups(), svc.BackupStatus(), err)
	}
	// A service that runs already does not take the file of another for its own.
	if err := errors.Join(os.RemoveAll(dir), os.MkdirAll(dir, 0o700), os.WriteFile(left, []byte("WG"), 0o600)); err != nil {
		t.Fatal(err)
	}
	svc.backups.last = time.Time{}
	if svc.scheduledBackup(ctx, now); backups() != 1 {
		t.Errorf("%d backups", backups())
	}
}

// A backup that is being written when the service stops leaves no part of it
// behind, is no failure, and the next start makes it.
func TestBackupWhileStopping(t *testing.T) {
	svc := backupService(t)
	dir := svc.Cfg.Backup.Dir
	dev, err := wg.NewDevice("mock", "wg0", t.TempDir(), false, svc.Log)
	if err != nil {
		t.Fatal(err)
	}
	svc.Device, svc.Collector = dev, wg.NewCollector(dev, time.Second, time.Hour, svc.Log)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.scheduledBackup(ctx, time.Now())
	}()
	files := func() []os.DirEntry {
		es, _ := os.ReadDir(dir)
		return es
	}
	for end := time.Now().Add(30 * time.Second); len(files()) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no backup was begun")
		}
	}
	cancel()
	svc.Shutdown(t.Context())
	if es := files(); len(es) != 0 {
		t.Errorf("%s is left when the service has stopped", es[0].Name())
	}
	<-done
	if st := svc.BackupStatus(); st.Err != "" || slices.Contains(auditActions(t, svc), "backup.failed") {
		t.Errorf("taken for a failure: %+v", st)
	}
	svc.scheduledBackup(ctx, time.Now())
	if len(files()) != 0 {
		t.Error("began another one")
	}
	svc.scheduledBackup(t.Context(), time.Now())
	if es := files(); len(es) != 1 || svc.BackupStatus().Count != 1 {
		t.Errorf("%d files afterwards", len(es))
	}
	// Who stops the service does not wait for ever.
	svc.backups.running.Lock()
	defer svc.backups.running.Unlock()
	short, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	svc.waitBackup(short)
}
