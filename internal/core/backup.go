package core

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/backup"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// MakeBackup returns the contents of a backup of st, once it is sure that
// master decrypts the secrets in it.
func MakeBackup(ctx context.Context, st *store.Store, master []byte, version string) (*backup.Contents, error) {
	c, err := backup.New(ctx, st, master, version)
	if err != nil {
		return nil, err
	}
	if err := CheckBackupKey(&c.Dump, master); err != nil {
		return nil, err
	}
	return c, nil
}

// CheckBackupKey reports whether master decrypts the secrets in a dump: the
// server key stands for all of them. A dump without a server key (of a
// server that was never started) passes.
func CheckBackupKey(d *store.Dump, master []byte) error {
	box, err := secure.NewBox(master)
	if err != nil {
		return err
	}
	for _, row := range d.Tables["app_settings"] {
		if name, _ := row["name"].(string); name != settingServerPrivate {
			continue
		}
		sealed, _ := row["val"].(string)
		if _, err := box.OpenString(sealed, "server:private_key"); err != nil {
			return errors.New("core: the secret key does not decrypt the server key")
		}
		return nil
	}
	return nil
}

// BackupStatus describes the scheduled backups.
type BackupStatus struct {
	Enabled  bool
	Dir      string
	Keep     int
	Interval time.Duration
	// Count, Last and LastSize describe the backups in Dir.
	Count    int
	Last     time.Time
	LastSize int64
	// Err is the error of the last run, if it failed.
	Err   string
	ErrAt time.Time
}

type backupState struct {
	mu    sync.Mutex
	err   error
	errAt time.Time
	// warnedLoose is set once the loose permissions of the backup
	// directory were logged.
	warnedLoose atomic.Bool
}

// backupRetry is how long a failed scheduled backup waits before the next
// attempt.
const backupRetry = time.Hour

// BackupStatus returns the state of the scheduled backups.
func (svc *Service) BackupStatus() BackupStatus {
	b := svc.Cfg.Backup
	st := BackupStatus{Enabled: b.Passphrase != "", Dir: b.Dir, Keep: b.Keep, Interval: b.Interval}
	if files, err := backup.List(b.Dir, time.Now()); err == nil && len(files) > 0 {
		st.Count = len(files)
		st.Last, _ = backup.FileTime(files[0].Name())
		st.LastSize = files[0].Size()
	}
	svc.backups.mu.Lock()
	if svc.backups.err != nil {
		st.Err, st.ErrAt = svc.backups.err.Error(), svc.backups.errAt
	}
	svc.backups.mu.Unlock()
	return st
}

// scheduledBackup writes a backup when the newest one is older than the
// interval, then removes the oldest beyond the number to keep.
func (svc *Service) scheduledBackup(ctx context.Context, now time.Time) {
	b := svc.Cfg.Backup
	if b.Passphrase == "" || len(svc.Master) == 0 {
		return
	}
	svc.backups.mu.Lock()
	failed, errAt := svc.backups.err != nil, svc.backups.errAt
	svc.backups.mu.Unlock()
	if failed && now.Sub(errAt) < backupRetry {
		return
	}
	if files, err := backup.List(b.Dir, now); err == nil && len(files) > 0 {
		// A few minutes of slack keep the time of day from drifting by
		// the check interval.
		if last, ok := backup.FileTime(files[0].Name()); ok && now.Sub(last) < b.Interval-5*time.Minute {
			return
		}
	}
	name, note, err := svc.writeBackup(ctx, now)
	svc.backups.mu.Lock()
	wasFailing := svc.backups.err != nil
	if err != nil {
		svc.backups.err, svc.backups.errAt = err, now
	} else {
		svc.backups.err = nil
	}
	svc.backups.mu.Unlock()
	if err != nil {
		svc.Log.Error("scheduled backup failed", "dir", b.Dir, "err", err)
		if !wasFailing {
			svc.Audit(ctx, nil, "", "backup.failed", "", err.Error())
		}
		return
	}
	svc.Log.Info("scheduled backup written", "file", filepath.Join(b.Dir, name))
	details := "scheduled"
	if note != "" {
		svc.Log.Warn("the scheduled backup is incomplete: "+note+"; shorten the audit log retention", "file", name)
		details += "; " + note
	}
	svc.Audit(ctx, nil, "", "backup.created", name, details)
	if future, _ := backup.Future(b.Dir, now); len(future) > 0 {
		svc.Log.Warn("ignoring backups dated in the future; check the clock, or move them away", "dir", b.Dir, "files", strings.Join(future, ", "))
	}
	removed, err := backup.Prune(b.Dir, b.Keep, now)
	if err != nil {
		svc.Log.Error("removing old backups failed", "dir", b.Dir, "err", err)
	}
	if len(removed) > 0 {
		svc.Log.Info("removed old backups", "files", strings.Join(removed, ", "))
	}
}

func (svc *Service) writeBackup(ctx context.Context, now time.Time) (name, note string, err error) {
	dir := svc.Cfg.Backup.Dir
	// A directory this server did not create may be shared on purpose, so
	// its permissions are left alone; the backups in it are readable by
	// their owner only, and encrypted.
	if _, err := os.Stat(dir); err == nil {
		if loose, err := secure.RestrictPermissions(dir, false); err != nil {
			return "", "", err
		} else if loose && !svc.backups.warnedLoose.Swap(true) {
			svc.Log.Warn("the backup directory is accessible by other users; the backups are encrypted, but consider restricting it", "path", dir)
		}
	} else if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	c, err := MakeBackup(ctx, svc.Store, svc.Master, svc.Version)
	if err != nil {
		return "", "", err
	}
	c.CreatedAt = now.UTC()
	// A name that is taken (by chance, or by someone else in a shared
	// directory) is not reused: another one is tried.
	for range 5 {
		name = backup.FileName(now)
		err = backup.WriteFile(filepath.Join(dir, name), c, svc.Cfg.Backup.Passphrase)
		if !errors.Is(err, fs.ErrExist) {
			break
		}
	}
	if err != nil {
		return "", "", fmt.Errorf("write %s: %w", name, err)
	}
	return name, c.OmittedNote(), nil
}
