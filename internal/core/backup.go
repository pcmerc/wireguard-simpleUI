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
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// ErrNoServerKey is returned for data without the private key of the server,
// which is made before anything else.
var ErrNoServerKey = errors.New("core: the server's private key is missing in the data")

// ErrBadServerKey is returned for data whose private key of the server can be
// decrypted, but is not a key: a server with it would not start.
var ErrBadServerKey = errors.New("core: the server's private key in the data is not a key")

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

// CheckKey reports whether master decrypts the secrets of the database, which
// can have an older schema. One without a server key passes.
func CheckKey(ctx context.Context, st *store.Store, master []byte) error {
	sealed, ok, err := st.GetSetting(ctx, settingServerPrivate)
	if err != nil || !ok {
		return err
	}
	return checkServerKey(sealed, master)
}

// HasServerKey reports whether the database has a server key: it was used by
// a server, or has the data of one.
func HasServerKey(ctx context.Context, st *store.Store) (bool, error) {
	_, ok, err := st.GetSetting(ctx, settingServerPrivate)
	return ok, err
}

func checkServerKey(sealed string, master []byte) error {
	box, err := secure.NewBox(master)
	if err != nil {
		return err
	}
	key, err := box.OpenString(sealed, "server:private_key")
	if err != nil {
		return errors.New("core: the secret key does not decrypt the server key")
	}
	if _, err := wg.PublicKey(key); err != nil {
		return ErrBadServerKey
	}
	return nil
}

// CheckBackupKey reports whether master decrypts the secrets in a dump: the
// server key stands for all of them. A dump without a server key passes only
// without accounts, as one of a server that was never started.
func CheckBackupKey(d *store.Dump, master []byte) error {
	for _, row := range d.Tables["app_settings"] {
		if name, _ := row["name"].(string); name == settingServerPrivate {
			sealed, _ := row["val"].(string)
			return checkServerKey(sealed, master)
		}
	}
	if len(d.Tables["app_users"]) > 0 {
		return ErrNoServerKey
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
	// running is held while a scheduled backup is written.
	running sync.Mutex
	mu      sync.Mutex
	err     error
	errAt   time.Time
	// looked is set once this service looked whether a backup is due: only
	// before that can one it began have been interrupted.
	looked bool
	// warnedLoose is set once the loose permissions of the backup
	// directory were logged.
	warnedLoose atomic.Bool
	// last and lastSize describe the last backup this service wrote, which
	// counts even if List leaves it out (someone linked it elsewhere), so
	// that it is not written again at every check.
	last     time.Time
	lastSize int64
	// hangs is set while the backup directory does not answer.
	hangs bool
}

// backupRetry is how long a failed scheduled backup waits before the next
// attempt.
const backupRetry = time.Hour

var errBackupInterrupted = errors.New("the service was stopped or killed while it wrote the last backup, which can be for want of memory; the next one is tried an hour after that")

// backupHangs is how long the work for a scheduled backup takes at most.
const backupHangs = time.Hour

var errBackupHangs = errors.New("the scheduled backup does not come to an end; does the backup directory answer, for example the server of a network share")

// watchBackups writes the scheduled backups, looking every so often whether
// one is due. It does nothing else, as a directory on a network share whose
// server is gone may never answer: that counts as a failed backup.
func (svc *Service) watchBackups(ctx context.Context, every, hangs time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		done := make(chan struct{})
		go func() {
			defer close(done)
			svc.scheduledBackup(ctx, time.Now())
		}()
		late := time.NewTimer(hangs)
		select {
		case <-done:
		case <-ctx.Done():
		case <-late.C:
			svc.backupHangs(ctx, true)
			select {
			case <-done:
				svc.backupHangs(ctx, false)
			case <-ctx.Done():
			}
		}
		late.Stop()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// backupHangs notes that the backup directory does not answer, or does again.
func (svc *Service) backupHangs(ctx context.Context, hangs bool) {
	b := &svc.backups
	b.mu.Lock()
	wasFailing := b.err != nil
	b.hangs = hangs
	if hangs {
		b.err, b.errAt = errBackupHangs, time.Now()
	} else if errors.Is(b.err, errBackupHangs) {
		b.err = nil
	}
	b.mu.Unlock()
	if !hangs {
		return
	}
	svc.Log.Error("scheduled backup failed", "dir", svc.Cfg.Backup.Dir, "err", errBackupHangs)
	if !wasFailing {
		svc.Audit(ctx, nil, "", "backup.failed", "", errBackupHangs.Error())
	}
}

// BackupStatus returns the state of the scheduled backups.
func (svc *Service) BackupStatus() BackupStatus {
	b := svc.Cfg.Backup
	st := BackupStatus{Enabled: b.Passphrase != "", Dir: b.Dir, Keep: b.Keep, Interval: b.Interval}
	svc.backups.mu.Lock()
	hangs := svc.backups.hangs
	svc.backups.mu.Unlock()
	if hangs {
		// Not looked at: that would not come to an end either.
	} else if files, err := backup.List(b.Dir, time.Now()); err == nil && len(files) > 0 {
		st.Count = len(files)
		st.Last, _ = backup.FileTime(files[0].Name())
		st.LastSize = files[0].Size()
	}
	svc.backups.mu.Lock()
	if svc.backups.last.After(st.Last) {
		st.Last, st.LastSize = svc.backups.last, svc.backups.lastSize
	}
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
	failed, errAt, last := svc.backups.err != nil, svc.backups.errAt, svc.backups.last
	first := !svc.backups.looked
	svc.backups.looked = true
	svc.backups.mu.Unlock()
	if failed && now.Sub(errAt) < backupRetry {
		return
	}
	if last.After(now.Add(backup.FutureSlack)) {
		last = time.Time{} // the clock was set back, as List does
	}
	if files, err := backup.List(b.Dir, now); err == nil && len(files) > 0 {
		if t, ok := backup.FileTime(files[0].Name()); ok && t.After(last) {
			last = t
		}
	}
	// A few minutes of slack keep the time of day from drifting by the
	// check interval.
	if !last.IsZero() && now.Sub(last) < b.Interval-5*time.Minute {
		return
	}
	var name, note string
	var size int64
	var err error
	if at, ok := backup.Interrupted(b.Dir, now); first && ok {
		// Not again at once: when a backup needs more memory than there is,
		// the service would never get further than this.
		now, err = at, errBackupInterrupted
	} else {
		svc.backups.running.Lock()
		defer svc.backups.running.Unlock()
		if ctx.Err() != nil { // nobody waits for it any more
			return
		}
		if err := backup.RemoveUnfinished(b.Dir, now); err != nil && !errors.Is(err, os.ErrNotExist) {
			svc.Log.Warn("removing unfinished backups failed", "dir", b.Dir, "err", err)
		}
		if name, size, note, err = svc.writeBackup(ctx, now); err != nil && ctx.Err() != nil {
			// The service stops: that is no failure, and the next start makes
			// this backup.
			svc.Log.Info("the scheduled backup was not finished, as the service stops", "dir", b.Dir)
			return
		}
	}
	svc.backups.mu.Lock()
	wasFailing := svc.backups.err != nil
	if err != nil {
		svc.backups.err, svc.backups.errAt = err, now
	} else {
		svc.backups.err = nil
		svc.backups.last, svc.backups.lastSize = now.UTC().Truncate(time.Second), size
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
		svc.Log.Warn("ignoring backups dated in the future; check the clock, or move them away", "dir", b.Dir, "count", len(future), "files", strings.Join(future[:min(len(future), 10)], ", "))
	}
	if ignored, _ := backup.Ignored(b.Dir); len(ignored) > 0 {
		svc.Log.Warn("ignoring files named like backups that belong to another user, that others can read or write, or that do not look like the backup their name says (last written before that time, or empty or another kind of file); they are not counted or removed, so they fill up the directory: check who made them, or the owner and permissions that a share gives them", "dir", b.Dir, "count", len(ignored), "files", strings.Join(ignored[:min(len(ignored), 10)], ", "))
	}
	removed, err := backup.Prune(b.Dir, b.Keep, now)
	if err != nil {
		svc.Log.Error("removing old backups failed", "dir", b.Dir, "err", err)
	}
	if len(removed) > 0 {
		svc.Log.Info("removed old backups", "files", strings.Join(removed, ", "))
	}
}

// waitBackup waits until no scheduled backup is written any more, or ctx is
// done but for a second for what else is to do. The context of the backup
// has ended: it removes what it wrote.
func (svc *Service) waitBackup(ctx context.Context) {
	if t, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, t.Add(-time.Second))
		defer cancel()
	}
	done := make(chan struct{})
	go func() {
		svc.backups.running.Lock()
		defer svc.backups.running.Unlock()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (svc *Service) writeBackup(ctx context.Context, now time.Time) (name string, size int64, note string, err error) {
	dir := svc.Cfg.Backup.Dir
	// A directory this server did not create may be shared on purpose, so
	// its permissions are left alone; the backups in it are readable by
	// their owner only, and encrypted.
	if _, err := os.Stat(dir); err == nil {
		if loose, err := secure.RestrictPermissions(dir, false); err != nil {
			return "", 0, "", err
		} else if loose && !svc.backups.warnedLoose.Swap(true) {
			svc.Log.Warn("the backup directory is accessible by other users; the backups are encrypted, but consider restricting it", "path", dir)
		}
	} else if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", 0, "", err
	}
	c, err := MakeBackup(ctx, svc.Store, svc.Master, svc.Version)
	if err != nil {
		return "", 0, "", err
	}
	c.CreatedAt = now.UTC()
	// A name that is taken (by chance, or by someone else in a shared
	// directory) is not reused: another one is tried.
	for range 5 {
		name = backup.FileName(now)
		err = backup.WriteFile(ctx, filepath.Join(dir, name), c, svc.Cfg.Backup.Passphrase)
		if !errors.Is(err, fs.ErrExist) {
			break
		}
	}
	if err != nil {
		return "", 0, "", fmt.Errorf("write %s: %w", name, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, name)); err == nil {
		size = fi.Size()
	}
	return name, size, c.OmittedNote(), nil
}
