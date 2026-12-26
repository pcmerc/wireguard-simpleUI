package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/pcmerc/wireguard-simpleui/internal/backup"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// stdin, stdout and stderr are variables for the tests.
var (
	stdin  io.Reader = os.Stdin
	stdout io.Writer = os.Stdout
	stderr io.Writer = os.Stderr
	// isTerminal reports whether standard input is a terminal.
	isTerminal = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
	// readSecret reads a line from the terminal without echo.
	readSecret = func() (string, error) {
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		return string(b), err
	}
)

// parseArgs parses flags placed before and after the positional arguments.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return rest, nil
		}
		rest = append(rest, args[0])
		args = args[1:]
	}
}

// backupCommand runs `wireguard-simpleui backup [flags] FILE`.
func backupCommand(args []string) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", os.Getenv("WGSUI_CONFIG"), "path to the YAML configuration file (optional)")
	passFile := fs.String("passphrase-file", "", "read the passphrase from the first line of this file (- for standard input)")
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage: wireguard-simpleui backup [flags] FILE

Writes an encrypted backup of the database and the secret key to FILE
(- for standard output). The service may keep running.

The passphrase comes from -passphrase-file, else from the backup passphrase
of the configuration (WGSUI_BACKUP_PASSPHRASE or _FILE), else from a prompt.

Flags:
`)
		fs.PrintDefaults()
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return 2
	}
	if len(rest) != 1 {
		fs.Usage()
		return 2
	}
	if err := runBackup(*configPath, *passFile, rest[0]); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

// errWorkerBackup: a worker has no database; everything it serves comes from
// the main server, which is the one to back up.
var errWorkerBackup = errors.New("this is a worker: it has no database to back up or restore; back up the main server instead")

func runBackup(configPath, passFile, out string) error {
	syscall.Umask(0o077)
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	if cfg.Worker() {
		return errWorkerBackup
	}
	if out != "-" {
		if _, err := os.Lstat(out); err == nil {
			return fmt.Errorf("%s already exists", out)
		}
	} else if f, ok := stdout.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		// It would add the messages and change the line ends of the backup.
		return errors.New("standard output is a terminal, which would damage the backup: name a file, or use a pipe (docker exec without -t, systemd-run with --pipe instead of --pty)")
	}
	master, _, err := currentKey(cfg)
	if err != nil {
		return fmt.Errorf("secret key: %w", err)
	}
	pass, err := passphrase(cfg, passFile, true)
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := store.OpenExisting(ctx, cfg.Database.Driver, cfg.Database.DSN, cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	c, err := core.MakeBackup(ctx, st, master, version)
	if err != nil {
		return err
	}
	if out == "-" {
		if err := backup.Encrypt(stdout, c, pass); err != nil {
			return err
		}
	} else if err := backup.WriteFile(ctx, out, c, pass); err != nil {
		return err
	}
	name := "standard output"
	if out != "-" {
		name = filepath.Base(out)
	}
	details := "command line"
	if note := c.OmittedNote(); note != "" {
		details += "; " + note
		fmt.Fprintf(stderr, "Note: %s; shorten the audit log retention to keep them all.\n", note)
	}
	recordCommand(ctx, cfg, st, &store.AuditEntry{Actor: "system", Action: "backup.created", Target: name, Details: details})
	fmt.Fprintf(stderr, "Backup written to %s: %s.\nKeep the passphrase safe: the backup cannot be restored without it, and it\nholds every secret of this server.\n", out, summary(&c.Dump))
	return nil
}

// recordCommand writes e to the audit log, and sends it to the log server
// where the service does: that one must also learn when the audit log
// itself was replaced. Forwarding to standard output is left out, which
// here is not the service's and may be the backup.
func recordCommand(ctx context.Context, cfg *config.Config, st *store.Store, e *store.AuditEntry) {
	if err := st.AddAudit(ctx, e); err != nil {
		fmt.Fprintln(stderr, "warning: cannot write the audit log:", err)
	}
	if cfg.Audit.Forward == "stdout" {
		return
	}
	f, err := auditForwarder(cfg, newLogger(stderr, "error"))
	if err != nil {
		fmt.Fprintln(stderr, "warning: cannot forward the audit log:", err)
	} else if f != nil {
		f.Send(e)
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		f.Close(ctx)
	}
}

// restoreCommand runs `wireguard-simpleui restore [flags] FILE`.
func restoreCommand(args []string) int {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(stderr)
	o := restoreOptions{}
	fs.StringVar(&o.configPath, "config", os.Getenv("WGSUI_CONFIG"), "path to the YAML configuration file (optional)")
	fs.StringVar(&o.passFile, "passphrase-file", "", "read the passphrase from the first line of this file (- for standard input)")
	fs.StringVar(&o.keyOut, "key-out", "", "also write the backup's secret key to this new file")
	fs.BoolVar(&o.yes, "yes", false, "do not ask for confirmation")
	fs.BoolVar(&o.noSafetyCopy, "no-safety-copy", false, "replace the current data without saving it first")
	fs.BoolVar(&o.rejoinWorkers, "rejoin-workers", false, "make every worker of a distributed setup join again with a new token")
	fs.BoolVar(&o.force, "force", false, "restore although a service may be running (see above)")
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage: wireguard-simpleui restore [flags] FILE

Replaces ALL data in the database with the backup in FILE, and installs the
secret key from the backup. Stop the service first: the restore refuses to
run while a service holds the data directory, or while the database holds
the record of a service that uses it (also from another host): a service
records that it runs while it does, and removes the record when it stops.
The restore checks again as it replaces the data. A record left by a
process of this host that no longer runs does not count. If the data
directory cannot be locked, or a service that was killed or whose host is
gone left its record, -force restores anyway. Everyone has to sign in
again afterwards; one-time links, invitations and join tokens are void.
Accounts, passwords, second factors, client keys and access are again as in
the backup: disable, delete or change again what was since, such as the
account of somebody who left or the key of a lost device.

The current data is saved first as wireguard-simpleui-before-restore-
<time>.wgsbk in the backup directory, encrypted with the configured backup
passphrase, else with the backup's. If it cannot be saved (its secret key
cannot be read, or does not decrypt it), the restore refuses unless
-no-safety-copy is given.

Workers of a distributed setup that joined after the backup was made must
join again; a worker that was replaced since is trusted again until its
location gets a new token. -rejoin-workers makes every worker join again.

If the secret key is set in the configuration (WGSUI_SECRET_KEY or
secret_key_file) and differs from the backup's key, the restore needs
-key-out: configure the key written there before starting the service.

Flags:
`)
		fs.PrintDefaults()
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return 2
	}
	if len(rest) != 1 {
		fs.Usage()
		return 2
	}
	o.file = rest[0]
	if err := runRestore(o); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

type restoreOptions struct {
	configPath, passFile, keyOut, file string
	yes, noSafetyCopy, rejoinWorkers   bool
	force                              bool
}

func runRestore(o restoreOptions) error {
	syscall.Umask(0o077)
	cfg, err := config.Load(o.configPath)
	if err != nil {
		return err
	}
	if cfg.Worker() {
		return errWorkerBackup
	}
	if o.passFile == "-" && !o.yes {
		return errors.New("-passphrase-file - reads standard input, so the confirmation cannot: add -yes")
	}
	keyIsOut := false
	if o.keyOut != "" {
		if fi, err := os.Lstat(o.keyOut); err == nil && !fi.Mode().IsRegular() {
			return fmt.Errorf("-key-out: %s already exists", o.keyOut)
		} else if err == nil {
			keyIsOut = true // which is fine when it has that key already
		}
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	lock, err := lockDataDir(cfg.DataDir)
	if errors.Is(err, errLocked) {
		return errors.New("the service is running: stop it before restoring")
	} else if err != nil {
		if !o.force {
			return fmt.Errorf("cannot lock the data directory, so a running service cannot be ruled out (%v): stop the service, then run again with -force", err)
		}
		fmt.Fprintln(stderr, "warning: cannot lock the data directory, so a running service cannot be ruled out:", err)
	}
	defer lock.Close()

	c, pass, err := readBackup(cfg, o.passFile, o.file)
	if err != nil {
		return err
	}
	if err := core.CheckBackupKey(&c.Dump, c.MasterKey); errors.Is(err, core.ErrNoServerKey) {
		return errors.New("the backup is incomplete: it has no private key of the server; nothing was changed")
	} else if errors.Is(err, core.ErrBadServerKey) {
		return errors.New("the backup is damaged: the private key of the server in it is not a key; nothing was changed")
	} else if err != nil {
		return errors.New("the secret key in the backup does not decrypt its data")
	}
	if err := c.Dump.Check(); err != nil {
		return fmt.Errorf("%w; nothing was changed", err)
	}
	if keyIsOut {
		// Written by a restore whose end is not known.
		if out, err := secure.LoadOrCreateMasterKey(o.keyOut, ""); err != nil || subtle.ConstantTimeCompare(out, c.MasterKey) != 1 {
			return fmt.Errorf("-key-out: %s already exists, with something else than the backup's secret key", o.keyOut)
		}
	}
	cur, keyPath, keyErr := currentKey(cfg)
	configured := cfg.SecretKey != ""
	if configured && keyErr != nil {
		return fmt.Errorf("secret key: %w", keyErr)
	}
	sameKey := keyErr == nil && subtle.ConstantTimeCompare(cur, c.MasterKey) == 1
	if configured && !sameKey && o.keyOut == "" {
		return errors.New("the secret key set in the configuration (WGSUI_SECRET_KEY or secret_key_file) differs from the backup's key: run again with -key-out FILE, and configure the key written there before starting the service")
	}

	ctx := context.Background()
	// Nothing is created or upgraded before the confirmation: a service of an
	// earlier version could not use the database any more.
	st, schema, err := store.OpenAsIs(ctx, cfg.Database.Driver, cfg.Database.DSN, cfg.DataDir)
	if err != nil && !errors.Is(err, store.ErrNoDatabase) {
		return err
	}
	defer func() {
		if st != nil {
			st.Close()
		}
	}()
	if schema > store.SchemaVersion() {
		return fmt.Errorf("the database was used by a newer version (its schema is version %d, this version uses %d): restore with that version or a newer one", schema, store.SchemaVersion())
	}
	older := st != nil && schema < store.SchemaVersion()
	hasData, users := older, 0
	if st != nil {
		// The lock covers only a service using this data directory; any
		// service using the database records that it does. Import checks
		// again.
		running, err := st.Instances(ctx)
		if err != nil {
			return err
		}
		if err := refuseRunning(running, o.force, true); err != nil {
			return err
		}
		if !older {
			if hasData, err = st.HasData(ctx); err != nil {
				return err
			}
		}
		if users, err = st.CountUsers(ctx); err != nil {
			return err
		}
	}

	// The safety copy is made now, so a restore that could not save the
	// current data stops before it asks. That of a database of an earlier
	// version is made once it is upgraded.
	var safety *backup.Contents
	saves := hasData && !o.noSafetyCopy
	cannotSave := func(err error) error {
		return fmt.Errorf("the current data cannot be saved first: %v; run again with -no-safety-copy to replace it without a copy", err)
	}
	copyCurrent := func() error {
		safety = nil // not two in memory
		if safety, err = core.MakeBackup(ctx, st, cur, version); err != nil {
			return cannotSave(err)
		}
		return nil
	}
	safetyPass, passName := pass, "the passphrase of this backup"
	if cfg.Backup.Passphrase != "" {
		safetyPass, passName = cfg.Backup.Passphrase, "the configured backup passphrase"
	}
	if saves {
		if keyErr != nil {
			return cannotSave(fmt.Errorf("its secret key cannot be read (%v)", keyErr))
		}
		if older {
			if err := core.CheckKey(ctx, st, cur); err != nil {
				return cannotSave(err)
			}
		} else if err := copyCurrent(); err != nil {
			return err
		}
		if err := backup.CheckPassphrase(safetyPass); err != nil {
			return cannotSave(err)
		}
		if err := checkFolder(cfg.Backup.Dir); err != nil {
			return cannotSave(err)
		}
	}
	workers := joinedWorkers(&c.Dump)
	if o.rejoinWorkers {
		for _, row := range c.Dump.Tables["locations"] {
			row["tls_pin"] = ""
		}
	}

	fmt.Fprintf(stderr, "Backup %s\n  made %s by version %s\n  %s\n", o.file, c.CreatedAt.Local().Format("2006-01-02 15:04:05 MST"), c.AppVersion, summary(&c.Dump))
	fmt.Fprintf(stderr, "Database: %s\n", describeDB(cfg))
	if hasData {
		fmt.Fprintf(stderr, "  It holds data now (%d user(s)). ALL its data will be replaced.\n", users)
		if older {
			fmt.Fprintln(stderr, "  It is of an earlier version, and is upgraded to this one first.")
		}
		if saves {
			fmt.Fprintf(stderr, "  It is saved first in %s, encrypted with %s.\n", cfg.Backup.Dir, passName)
		} else {
			fmt.Fprintln(stderr, "  It is NOT saved first (-no-safety-copy).")
		}
	}
	if !configured && !sameKey {
		if errors.Is(keyErr, os.ErrNotExist) {
			fmt.Fprintf(stderr, "The backup's secret key will be installed as %s.\n", keyPath)
		} else {
			fmt.Fprintf(stderr, "The secret key %s will be replaced by the backup's key.\n", keyPath)
		}
	}
	fmt.Fprintln(stderr, "Everyone will have to sign in again; one-time links, invitations and join tokens become void.")
	fmt.Fprintln(stderr, "Accounts, passwords, second factors, client keys and access will be as in the backup: disable, delete or\nchange again what was since. The audit log of now is replaced too; export it before if you need it for that.")
	if workers > 0 && o.rejoinWorkers {
		fmt.Fprintf(stderr, "Every worker (%d) will have to join again with a new token from its location's page.\n", workers)
	} else if workers > 0 {
		fmt.Fprintf(stderr, "%d worker(s) joined when the backup was made. A worker that joined later must join again;\na worker that was replaced since is trusted again until its location gets a new token\n(-rejoin-workers makes every worker join again).\n", workers)
	}
	if !o.yes {
		if !isTerminal() {
			return errors.New("standard input is not a terminal: add -yes to restore without confirmation")
		}
		fmt.Fprint(stderr, `Type "restore" to continue: `)
		line, _ := bufio.NewReader(stdin).ReadString('\n')
		if strings.TrimSpace(line) != "restore" {
			return errors.New("cancelled; nothing was changed")
		}
	}

	// upgraded adds to an error that the schema is not that of before.
	upgraded := func(err error) error { return err }
	switch {
	case st == nil:
		if st, err = store.Open(ctx, cfg.Database.Driver, cfg.Database.DSN, cfg.DataDir); err != nil {
			return err
		}
		// There was none a moment ago.
		if err := noDataSince(ctx, st); err != nil {
			return err
		}
	case older:
		running, err := st.Instances(ctx)
		if err != nil {
			return err
		}
		if err := refuseRunning(running, o.force, false); err != nil {
			return fmt.Errorf("%w; nothing was changed", err)
		}
		upgraded = func(err error) error {
			return fmt.Errorf("%w (the database still has its data, but was upgraded: a service of an earlier version can no longer use it)", err)
		}
		if err := st.Upgrade(ctx); err != nil {
			return fmt.Errorf("upgrading the database: %w", err)
		}
		if saves {
			if err := copyCurrent(); err != nil {
				return upgraded(err)
			}
		}
	case !o.yes && saves:
		// While the question waited, a server of another host may have run and
		// stopped again: what it changed belongs in the copy.
		if err := copyCurrent(); err != nil {
			return err
		}
	case !o.yes && !hasData:
		if err := noDataSince(ctx, st); err != nil {
			return err
		}
	}

	stamp := time.Now().UTC().Format("20060102-150405")
	if safety != nil {
		if err := saveSafetyCopy(ctx, cfg, safety, safetyPass, passName, stamp); err != nil {
			return upgraded(err)
		}
	}
	// Without the data of the backup, its key is of no use.
	var keyFiles []string
	var newKey, leftKey string
	defer func() {
		for _, f := range keyFiles {
			os.Remove(f)
		}
		if leftKey != "" {
			_ = os.Rename(leftKey, newKey)
		}
	}()
	if o.keyOut != "" && !keyIsOut {
		if err := writeKey(o.keyOut, c.MasterKey); err != nil {
			return upgraded(fmt.Errorf("-key-out: %w", err))
		}
		keyFiles = append(keyFiles, o.keyOut)
	}
	if !configured && !sameKey {
		newKey = keyPath + restoringExt
		// What an interrupted restore left may be the only key of the data
		// that is there: it stays until that is replaced.
		if err := os.Rename(newKey, newKey+"-"+stamp); err == nil {
			leftKey = newKey + "-" + stamp
		} else if !errors.Is(err, os.ErrNotExist) {
			return upgraded(fmt.Errorf("secret key: %w; no data was changed", err))
		}
		if err := writeKey(newKey, c.MasterKey); err != nil {
			return upgraded(fmt.Errorf("secret key: %w; no data was changed", err))
		}
		keyFiles = append(keyFiles, newKey)
	}
	// A service that started meanwhile has recorded that it runs before
	// reading the database; the import refuses then.
	if err := st.Import(ctx, &c.Dump, func(all []*store.Instance) error { return refuseRunning(all, o.force, false) }); errors.Is(err, store.ErrUnsure) {
		err = fmt.Errorf("%w: run the restore again", err)
		if len(keyFiles) > 0 {
			// It may be the only one that decrypts what is there now.
			err = fmt.Errorf("%w; until then, the backup's secret key is kept as %s", err, strings.Join(keyFiles, " and "))
			keyFiles = nil
		}
		if leftKey != "" {
			err = fmt.Errorf("%w, and the key of an earlier restore as %s", err, leftKey)
			leftKey = ""
		}
		return err
	} else if err != nil {
		return upgraded(fmt.Errorf("%w; no data was changed", err))
	}
	keyFiles = nil
	// On the disk before a key is replaced or removed: with a power failure in
	// between, the data of before would have the key of the backup, or none.
	logErr := st.EmptyLog(ctx)
	if leftKey != "" {
		if logErr == nil {
			_ = os.Remove(leftKey)
		} else {
			fmt.Fprintf(stderr, "The key of an earlier restore stays as %s: remove it when the service runs.\n", leftKey)
		}
		leftKey = ""
	}
	if o.keyOut != "" {
		fmt.Fprintf(stderr, "The backup's secret key was written to %s.\n", o.keyOut)
	}
	if newKey != "" {
		if err := installKey(newKey, keyPath, stamp); err != nil {
			return fmt.Errorf("the data was restored, but the secret key was not: move %s to %s before starting the service (%w)", newKey, keyPath, err)
		}
	}
	details := fmt.Sprintf("backup made %s by version %s", c.CreatedAt.UTC().Format(time.RFC3339), c.AppVersion)
	if o.rejoinWorkers {
		details += "; workers must join again"
	}
	recordCommand(ctx, cfg, st, &store.AuditEntry{Actor: "system", Action: "backup.restored", Target: filepath.Base(o.file), Details: details})
	fmt.Fprintln(stderr, "Restored. Start the service.")
	if configured && !sameKey {
		fmt.Fprintf(stderr, "Before that, configure the secret key in %s (WGSUI_SECRET_KEY_FILE or secret_key_file).\n", o.keyOut)
	}
	if msg, err := locationsIgnored(ctx, cfg, st); err == nil && msg != "" {
		fmt.Fprintln(stderr, "warning:", msg)
	}
	return nil
}

// noDataSince refuses when the database, which had no data, has some now: it
// would be replaced without a word and without a copy.
func noDataSince(ctx context.Context, st *store.Store) error {
	if has, err := st.HasData(ctx); err != nil {
		return err
	} else if has {
		return errors.New("the database has data that was not there before; nothing was changed: run the restore again")
	}
	return nil
}

// refuseRunning refuses while a service recorded that it uses the database,
// unless forced; warn prints the records that -force ignores. A record left
// by a process of this host that no longer runs does not count, but one of
// another host of the same name does. Records are not judged by their age:
// the clocks of the hosts may differ.
func refuseRunning(all []*store.Instance, force, warn bool) error {
	for _, in := range all {
		if core.Stopped(in) {
			if warn {
				fmt.Fprintf(stderr, "Ignoring the record of process %d of this host, which no longer runs.\n", in.PID)
			}
			continue
		}
		msg := fmt.Sprintf("a service using this database (on %s, process %d) recorded that it runs, last at %s by its clock, and has not recorded that it stopped",
			hostName(in), in.PID, time.Unix(in.At, 0).UTC().Format(time.RFC3339))
		if !force {
			return fmt.Errorf("%s: stop it before restoring. If it no longer runs (it was killed, or its host is gone or was started again since), run again with -force", msg)
		}
		if warn {
			fmt.Fprintln(stderr, "warning:", msg)
		}
	}
	return nil
}

// hostName returns the host of in as it can be shown.
func hostName(in *store.Instance) string {
	if !hostRe.MatchString(in.Host) {
		return "an unknown host"
	}
	return in.Host
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

// joinedWorkers counts the locations of a dump that a worker had joined.
func joinedWorkers(d *store.Dump) int {
	n := 0
	for _, row := range d.Tables["locations"] {
		if pin, _ := row["tls_pin"].(string); pin != "" {
			n++
		}
	}
	return n
}

// checkFolder reports whether a file can be written in dir, and leaves
// nothing behind.
func checkFolder(dir string) error {
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		defer os.Remove(dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".check-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	return f.Close()
}

// saveSafetyCopy writes the current data before a restore replaces it.
func saveSafetyCopy(ctx context.Context, cfg *config.Config, c *backup.Contents, pass, passName, stamp string) error {
	if err := os.MkdirAll(cfg.Backup.Dir, 0o700); err != nil {
		return fmt.Errorf("save the current data: %w", err)
	}
	base := filepath.Join(cfg.Backup.Dir, "wireguard-simpleui-before-restore-"+stamp)
	path := base + backup.Ext
	var err error
	for i := 2; ; i++ {
		err = backup.WriteFile(ctx, path, c, pass)
		if !errors.Is(err, os.ErrExist) || i > 99 {
			break
		}
		path = fmt.Sprintf("%s-%d%s", base, i, backup.Ext)
	}
	if err != nil {
		return fmt.Errorf("save the current data: %w", err)
	}
	fmt.Fprintf(stderr, "The current data was saved to %s (%s).\n", path, passName)
	if note := c.OmittedNote(); note != "" {
		fmt.Fprintf(stderr, "Note: in that copy, %s.\n", note)
	}
	return nil
}

// restoringExt ends the name of the backup's key until it is installed.
const restoringExt = ".restoring"

// afterRestore says how to go on when a restore was interrupted, left the key
// of its backup beside keyPath, and the key at keyPath is missing or does not
// decrypt the data. It returns "" when none was interrupted, or when that key
// is of no use either. Nothing is changed.
func afterRestore(ctx context.Context, cfg *config.Config, keyPath string) (string, error) {
	left := keyPath + restoringExt
	if _, err := os.Lstat(left); err != nil {
		return keptKey(ctx, cfg, keyPath), nil
	}
	cannotTell := func(err error) (string, error) {
		return "", fmt.Errorf("a restore was interrupted, and whether it replaced the data cannot be told: %w", err)
	}
	key, err := secure.LoadOrCreateMasterKey(left, "")
	if err != nil {
		return cannotTell(fmt.Errorf("%s: %w", left, err))
	}
	st, _, err := store.OpenAsIs(ctx, cfg.Database.Driver, cfg.Database.DSN, cfg.DataDir)
	has := false
	if err == nil {
		defer st.Close()
		has, err = core.HasServerKey(ctx, st)
	}
	if err != nil && !errors.Is(err, store.ErrNoDatabase) {
		return cannotTell(err)
	}
	if !has {
		return fmt.Sprintf("a restore was interrupted before the data of its backup was in the database, which is empty: restore again. To start a new server instead, remove %s", left), nil
	}
	if core.CheckKey(ctx, st, key) != nil {
		return keptKey(ctx, cfg, keyPath), nil
	}
	return fmt.Sprintf("a restore was interrupted before it was done: the database has the data of its backup already, whose key is %s: move that file to %s (keep the key that is there under another name, if there is one), or restore again with -no-safety-copy", left, keyPath), nil
}

// keptKey says that a key which a restore kept beside keyPath decrypts the
// data: the power failed before the restored data was on the disk, or the
// data was put back. It returns "" when none does.
func keptKey(ctx context.Context, cfg *config.Config, keyPath string) string {
	entries, err := os.ReadDir(filepath.Dir(keyPath))
	if err != nil {
		return ""
	}
	var kept []string
	for _, e := range entries {
		if n, ok := strings.CutPrefix(e.Name(), filepath.Base(keyPath)); ok && (strings.HasPrefix(n, replacedExt) || strings.HasPrefix(n, restoringExt+"-")) {
			kept = append(kept, filepath.Join(filepath.Dir(keyPath), e.Name()))
		}
	}
	if len(kept) == 0 {
		return ""
	}
	st, _, err := store.OpenAsIs(ctx, cfg.Database.Driver, cfg.Database.DSN, cfg.DataDir)
	if err != nil {
		return ""
	}
	defer st.Close()
	if has, err := core.HasServerKey(ctx, st); err != nil || !has {
		return ""
	}
	for _, path := range kept {
		if key, err := secure.LoadOrCreateMasterKey(path, ""); err == nil && core.CheckKey(ctx, st, key) == nil {
			return fmt.Sprintf("the data in the database is that of the key that a restore kept as %s: move that file to %s (keep the key that is there under another name, if there is one)", path, keyPath)
		}
	}
	return ""
}

// replacedExt begins what installKey adds to the name of the old key.
const replacedExt = ".replaced-"

// installKey moves the new key file into place, keeping the old one.
func installKey(newKey, keyPath, stamp string) error {
	if _, err := os.Lstat(keyPath); err == nil {
		old := keyPath + replacedExt + stamp
		if err := os.Rename(keyPath, old); err != nil {
			return err
		}
		fmt.Fprintf(stderr, "The previous secret key was kept as %s.\n", old)
	}
	return os.Rename(newKey, keyPath)
}

// currentKey returns the master key: the configured one, or the one in
// <data_dir>/secret.key. Unlike the service, it never creates a key.
func currentKey(cfg *config.Config) (key []byte, path string, err error) {
	path = filepath.Join(cfg.DataDir, "secret.key")
	if cfg.SecretKey != "" {
		key, err = secure.LoadOrCreateMasterKey("", cfg.SecretKey)
		return key, "", err
	}
	if _, err := os.Stat(path); err != nil {
		return nil, path, err
	}
	key, err = secure.LoadOrCreateMasterKey(path, "")
	return key, path, err
}

// writeKey writes a key file the way the service creates one.
func writeKey(path string, key []byte) error {
	return secure.WriteNew(path, func(w io.Writer) error {
		_, err := io.WriteString(w, base64.StdEncoding.EncodeToString(key)+"\n")
		return err
	})
}

// passphrase returns the passphrase for a new backup (confirm) or for
// reading one.
func passphrase(cfg *config.Config, passFile string, confirm bool) (string, error) {
	var p string
	switch {
	case passFile != "":
		var err error
		if p, err = config.ReadFirstLine(passFile); err != nil {
			return "", fmt.Errorf("passphrase: %w", err)
		}
	case cfg.Backup.Passphrase != "":
		p = cfg.Backup.Passphrase
	case isTerminal():
		var err error
		if p, err = prompt("Backup passphrase: "); err != nil {
			return "", err
		}
		if confirm {
			if err := backup.CheckPassphrase(p); err != nil {
				return "", err
			}
			again, err := prompt("Repeat the passphrase: ")
			if err != nil {
				return "", err
			}
			if again != p {
				return "", errors.New("the passphrases do not match")
			}
		}
	default:
		return "", errors.New("no passphrase: use -passphrase-file, set WGSUI_BACKUP_PASSPHRASE(_FILE), or run in a terminal")
	}
	if confirm {
		if err := backup.CheckPassphrase(p); err != nil {
			return "", err
		}
	}
	return p, nil
}

func prompt(label string) (string, error) {
	fmt.Fprint(stderr, label)
	p, err := readSecret()
	fmt.Fprintln(stderr)
	return p, err
}

// readBackup decrypts the file. Without -passphrase-file it tries the
// configured passphrase, then asks.
func readBackup(cfg *config.Config, passFile, path string) (*backup.Contents, string, error) {
	try := func(p string) (*backup.Contents, error) {
		c, err := backup.ReadFile(path, p)
		if err == nil && c.SchemaVersion > store.SchemaVersion() {
			return nil, backup.ErrNewer
		}
		return c, err
	}
	if passFile == "" && cfg.Backup.Passphrase != "" {
		c, err := try(cfg.Backup.Passphrase)
		if err == nil {
			return c, cfg.Backup.Passphrase, nil
		}
		if !errors.Is(err, backup.ErrDecrypt) || !isTerminal() {
			return nil, "", err
		}
		fmt.Fprintln(stderr, "The configured backup passphrase does not open this file.")
		p, err := prompt("Backup passphrase: ")
		if err != nil {
			return nil, "", err
		}
		c, err = try(p)
		return c, p, err
	}
	p, err := passphrase(cfg, passFile, false)
	if err != nil {
		return nil, "", err
	}
	c, err := try(p)
	return c, p, err
}

// summary counts the main objects in a dump.
func summary(d *store.Dump) string {
	return fmt.Sprintf("%d user(s), %d group(s), %d client(s), %d audit entries",
		len(d.Tables["app_users"]), len(d.Tables["app_groups"]), len(d.Tables["clients"]), len(d.Tables["audit_log"]))
}

func describeDB(cfg *config.Config) string {
	if cfg.Database.Driver == "sqlite" && cfg.Database.DSN == "" {
		return "SQLite, " + filepath.Join(cfg.DataDir, "wireguard-simpleui.db")
	}
	return cfg.Database.Driver + " (from the configured DSN)"
}
