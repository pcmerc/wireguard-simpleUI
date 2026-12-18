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
	} else if err := backup.WriteFile(out, c, pass); err != nil {
		return err
	}
	name := "standard output"
	if out != "-" {
		name = filepath.Base(out)
	}
	if err := st.AddAudit(ctx, &store.AuditEntry{Actor: "system", Action: "backup.created", Target: name, Details: "command line"}); err != nil {
		fmt.Fprintln(stderr, "warning: cannot write the audit log:", err)
	}
	fmt.Fprintf(stderr, "Backup written to %s: %s.\nKeep the passphrase safe: the backup cannot be restored without it, and it\nholds every secret of this server.\n", out, summary(&c.Dump))
	return nil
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
	fs.Usage = func() {
		fmt.Fprint(stderr, `Usage: wireguard-simpleui restore [flags] FILE

Replaces ALL data in the database with the backup in FILE, and installs the
secret key from the backup. Stop the service first. Everyone has to sign in
again afterwards; one-time links and invitations are void.

The current data is saved first, encrypted with the same passphrase, as
wireguard-simpleui-before-restore-<time>.wgsbk in the backup directory.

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
	yes                                bool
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
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	lock, err := lockDataDir(cfg.DataDir)
	if errors.Is(err, errLocked) {
		return errors.New("the service is running: stop it before restoring")
	} else if err != nil {
		fmt.Fprintln(stderr, "warning: cannot lock the data directory, so a running service cannot be detected:", err)
	}
	defer lock.Close()

	c, pass, err := readBackup(cfg, o.passFile, o.file)
	if err != nil {
		return err
	}
	if err := core.CheckBackupKey(&c.Dump, c.MasterKey); err != nil {
		return errors.New("the secret key in the backup does not decrypt its data")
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
	st, err := store.Open(ctx, cfg.Database.Driver, cfg.Database.DSN, cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	users, err := st.CountUsers(ctx)
	if err != nil {
		return err
	}

	fmt.Fprintf(stderr, "Backup %s\n  made %s by version %s\n  %s\n", o.file, c.CreatedAt.Local().Format("2006-01-02 15:04:05 MST"), c.AppVersion, summary(&c.Dump))
	fmt.Fprintf(stderr, "Database: %s\n", describeDB(cfg))
	if users > 0 {
		fmt.Fprintf(stderr, "  It holds %d user(s) now. ALL its data will be replaced.\n", users)
	}
	if !configured && !sameKey {
		if errors.Is(keyErr, os.ErrNotExist) {
			fmt.Fprintf(stderr, "The backup's secret key will be installed as %s.\n", keyPath)
		} else {
			fmt.Fprintf(stderr, "The secret key %s will be replaced by the backup's key.\n", keyPath)
		}
	}
	fmt.Fprintln(stderr, "Everyone will have to sign in again; one-time links and invitations become void.")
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

	stamp := time.Now().UTC().Format("20060102-150405")
	if users > 0 {
		if err := safetyBackup(ctx, cfg, st, cur, keyErr, pass, stamp); err != nil {
			return err
		}
	}
	if o.keyOut != "" {
		if err := writeKey(o.keyOut, c.MasterKey); err != nil {
			return fmt.Errorf("-key-out: %w", err)
		}
		fmt.Fprintf(stderr, "The backup's secret key was written to %s.\n", o.keyOut)
	}
	var newKey string
	if !configured && !sameKey {
		newKey = keyPath + ".restoring"
		if err := os.Remove(newKey); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := writeKey(newKey, c.MasterKey); err != nil {
			return fmt.Errorf("secret key: %w", err)
		}
	}
	if err := st.Import(ctx, &c.Dump); err != nil {
		if newKey != "" {
			os.Remove(newKey)
		}
		return fmt.Errorf("%w; nothing was changed", err)
	}
	if newKey != "" {
		if err := installKey(newKey, keyPath, stamp); err != nil {
			return fmt.Errorf("the data was restored, but the secret key was not: move %s to %s before starting the service (%w)", newKey, keyPath, err)
		}
	}
	details := fmt.Sprintf("backup made %s by version %s", c.CreatedAt.UTC().Format(time.RFC3339), c.AppVersion)
	if err := st.AddAudit(ctx, &store.AuditEntry{Actor: "system", Action: "backup.restored", Target: filepath.Base(o.file), Details: details}); err != nil {
		fmt.Fprintln(stderr, "warning: cannot write the audit log:", err)
	}
	fmt.Fprintln(stderr, "Restored. Start the service.")
	if configured && !sameKey {
		fmt.Fprintf(stderr, "Before that, configure the secret key in %s (WGSUI_SECRET_KEY_FILE or secret_key_file).\n", o.keyOut)
	}
	return nil
}

// safetyBackup saves the current data before a restore replaces it.
func safetyBackup(ctx context.Context, cfg *config.Config, st *store.Store, key []byte, keyErr error, pass, stamp string) error {
	if keyErr != nil {
		fmt.Fprintf(stderr, "warning: the current data is not saved first: its secret key cannot be read (%v)\n", keyErr)
		return nil
	}
	if err := os.MkdirAll(cfg.Backup.Dir, 0o700); err != nil {
		return fmt.Errorf("save the current data: %w", err)
	}
	c, err := backup.New(ctx, st, key, version)
	if err != nil {
		return fmt.Errorf("save the current data: %w", err)
	}
	base := filepath.Join(cfg.Backup.Dir, "wireguard-simpleui-before-restore-"+stamp)
	path := base + backup.Ext
	for i := 2; ; i++ {
		err = backup.WriteFile(path, c, pass)
		if !errors.Is(err, os.ErrExist) || i > 99 {
			break
		}
		path = fmt.Sprintf("%s-%d%s", base, i, backup.Ext)
	}
	if err != nil {
		return fmt.Errorf("save the current data: %w", err)
	}
	fmt.Fprintf(stderr, "The current data was saved to %s (same passphrase).\n", path)
	return nil
}

// installKey moves the new key file into place, keeping the old one.
func installKey(newKey, keyPath, stamp string) error {
	if _, err := os.Lstat(keyPath); err == nil {
		old := keyPath + ".replaced-" + stamp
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
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n"); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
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
