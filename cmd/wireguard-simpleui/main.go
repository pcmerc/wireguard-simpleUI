// Command wireguard-simpleui runs WireGuard together with its web UI.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"github.com/pcmerc/wireguard-simpleui/internal/auditfwd"
	"github.com/pcmerc/wireguard-simpleui/internal/cluster"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/i18n"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/web"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
	assets "github.com/pcmerc/wireguard-simpleui/web"
)

var version = "dev"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "healthcheck":
			os.Exit(healthcheck())
		case "backup":
			os.Exit(backupCommand(os.Args[2:]))
		case "restore":
			os.Exit(restoreCommand(os.Args[2:]))
		}
	}
	configPath := flag.String("config", os.Getenv("WGSUI_CONFIG"), "path to the YAML configuration file (optional)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("wireguard-simpleui", version)
		return
	}
	// Not a server, when another command was meant.
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "error: unknown command %q; the commands are backup, restore and healthcheck, before any option\n", flag.Arg(0))
		os.Exit(2)
	}
	if err := run(*configPath); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func newLogger(w io.Writer, level string) *slog.Logger {
	var l slog.Level
	switch strings.ToLower(level) {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: l, ReplaceAttr: mail.HideInLog}))
}

func run(configPath string) error {
	// Files created from here on (database, WAL, keys, runtime config) are
	// private to the service account.
	syscall.Umask(0o077)
	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}
	log := newLogger(os.Stdout, cfg.LogLevel)
	web.Version = version
	log.Info("starting wireguard-simpleUI", "version", version, "mode", cfg.Cluster.Mode, "implementation", cfg.WireGuard.Implementation)
	for _, w := range cfg.Warnings {
		log.Warn("check the configuration", "problem", w)
	}

	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	// Held until the process exits: a restore refuses to run meanwhile.
	lock, err := lockDataDir(cfg.DataDir)
	if errors.Is(err, errLocked) {
		return fmt.Errorf("%s is in use: is another instance running, or a restore?", cfg.DataDir)
	} else if err != nil {
		log.Warn("cannot lock the data directory; a restore cannot tell that the service is running", "err", err)
	}
	defer lock.Close()
	// The key given in the configuration (secret_key_file is read into
	// SecretKey with it; an empty one is refused, never replaced by a new
	// key), else the data directory's.
	keyPath := filepath.Join(cfg.DataDir, "secret.key")
	if cfg.SecretKeyFile != "" {
		keyPath = cfg.SecretKeyFile
	}
	var keyErr error // of a worker, which disconnects its clients before it stops
	if cfg.SecretKeyErr != nil {
		keyErr = fmt.Errorf("secret key: %w", cfg.SecretKeyErr)
	} else if _, err := os.Lstat(keyPath); cfg.SecretKey == "" && errors.Is(err, os.ErrNotExist) {
		// Not a first start: a new key would be the wrong one.
		if state := filepath.Join(cfg.DataDir, cluster.StateFile); cfg.Worker() {
			if _, err := os.Lstat(state); !errors.Is(err, os.ErrNotExist) {
				keyErr = fmt.Errorf("secret key: there is no %s, which this worker needs to read %s: configure it with WGSUI_SECRET_KEY or WGSUI_SECRET_KEY_FILE as before, or put the file back; without the key, %s", keyPath, state, cluster.Anew(state))
			}
		} else if hint, err := afterRestore(context.Background(), cfg, keyPath); err != nil {
			return fmt.Errorf("secret key: there is no %s: %w", keyPath, err)
		} else if hint != "" {
			return fmt.Errorf("secret key: there is no %s: %s", keyPath, hint)
		} else if has, err := hasData(context.Background(), cfg); err != nil {
			return err
		} else if has {
			return fmt.Errorf("secret key: there is no %s, and the database has the data of a server, which needs its key: configure it with WGSUI_SECRET_KEY or WGSUI_SECRET_KEY_FILE as before, or put the file back from a backup", keyPath)
		}
	}
	var master []byte
	if keyErr == nil {
		if master, err = secure.LoadOrCreateMasterKey(keyPath, cfg.SecretKey); err != nil {
			err = fmt.Errorf("secret key: %w", err)
			if !cfg.Worker() {
				return err
			}
			keyErr = err
		}
	}
	if lock != nil {
		// Second names of a key, or a part of one, from a process that was killed.
		own := filepath.Join(cfg.DataDir, "secret.key")
		if err := errors.Join(secure.RemoveUnfinished(own), secure.RemoveUnfinished(own+restoringExt)); err != nil {
			log.Warn("removing unfinished files of the secret key failed", "err", err)
		}
	}
	restrictDataPermissions(log, cfg.DataDir, cfg.SecretKeyFile)
	var box *secure.Box
	if keyErr == nil {
		if box, err = secure.NewBox(master); err != nil {
			return err
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if cfg.Worker() {
		return runWorker(ctx, cfg, log, box, keyErr)
	}
	warnTrustedProxies(log, cfg, hasInterface)
	checkRoles(log, cfg)
	if cfg.Backup.PassphraseFile != "" && cfg.Backup.Passphrase == "" {
		log.Warn("the file with the backup passphrase is empty: no scheduled backups are made", "setting", "WGSUI_BACKUP_PASSPHRASE_FILE")
	}
	log.Info("opening the database", "driver", cfg.Database.Driver)
	warnUpgrade(ctx, cfg, log)
	st, err := store.Open(ctx, cfg.Database.Driver, cfg.Database.DSN, cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	if did, err := st.Overwrite(ctx); err != nil {
		log.Warn("the database file may still hold what was deleted by versions before 0.11.1; it is rewritten at the next start", "err", err)
	} else if did {
		log.Info("the database file was rewritten, without what versions before 0.11.1 left of deleted data")
	}

	dev, err := wg.NewDevice(cfg.WireGuard.Implementation, cfg.WireGuard.Interface, filepath.Join(cfg.DataDir, "run"), cfg.WireGuard.ManageInterface, log)
	if err != nil {
		return err
	}
	svc := &core.Service{
		Cfg:       cfg,
		Store:     st,
		Box:       box,
		Master:    master,
		Version:   version,
		Device:    dev,
		Collector: wg.NewCollector(dev, cfg.WireGuard.StatsInterval, time.Hour, log),
		Firewall:  firewall.NewManager(newRunner(cfg, log), log),
		Log:       log,
	}
	if svc.I18n, err = i18n.Load(assets.FS, "locales"); err != nil {
		return err
	}
	svc.Mailer = mail.NewMailer(svc.MailConfig, mail.SMTP{}, log)
	if svc.Forward, err = auditForwarder(cfg, log); err != nil {
		return err
	}
	if svc.Forward != nil {
		// Last of all: whatever still writes to the audit log is before it.
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			svc.Forward.Close(ctx)
		}()
	}
	// Before Init reads the database: a restore refuses while the record is
	// there, and one in progress finishes first.
	stopRecord, err := svc.RecordRunning(ctx)
	if err != nil {
		return err
	}
	defer stopRecord()
	if err := svc.Init(ctx); errors.Is(err, core.ErrWrongKey) && cfg.SecretKey != "" {
		return fmt.Errorf("%w. After a restore with -key-out, the key to configure is in the file named there", err)
	} else if errors.Is(err, core.ErrWrongKey) {
		if hint, rerr := afterRestore(ctx, cfg, keyPath); rerr != nil {
			return fmt.Errorf("%w: %w", err, rerr)
		} else if hint != "" {
			return fmt.Errorf("%w: %s", err, hint)
		}
		return err
	} else if err != nil {
		return err
	}
	left := filepath.Join(cfg.DataDir, "secret.key") + restoringExt
	if _, err := os.Lstat(left); err != nil {
		// No restore was interrupted.
	} else if key, err := secure.LoadOrCreateMasterKey(left, ""); err == nil && secure.Equal(string(key), string(master)) {
		log.Warn("an interrupted restore left a copy of the secret key in use, which can be removed", "file", left)
	} else {
		log.Warn("a restore was interrupted before it replaced any data; restore again if you still want to, and remove the key that it left", "file", left)
	}
	var clusterID *cluster.Identity
	if cfg.Main() {
		if clusterID, err = cluster.LoadOrCreateMain(ctx, st, box); err != nil {
			return err
		}
		svc.ClusterCert = clusterID.Cert
	}
	if msg, err := locationsIgnored(ctx, cfg, st); err != nil {
		return err
	} else if msg != "" {
		log.Warn(msg)
	}
	if err := svc.Sync(ctx); err != nil {
		log.Warn("initial synchronisation failed; the UI is still available to fix the configuration", "err", err)
	}

	srv, err := web.New(svc, log)
	if err != nil {
		return err
	}
	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		TLSConfig: &tls.Config{
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
		},
	}

	// Requests that are answered while the service stops still send emails.
	mailCtx, endMail := context.WithCancel(context.WithoutCancel(ctx))
	mailed := make(chan struct{})
	go func() { svc.Mailer.Run(mailCtx); close(mailed) }()
	defer func() { endMail(); <-mailed }()

	bgCtx, bgCancel := context.WithCancel(ctx)
	defer bgCancel()
	go svc.RunBackground(bgCtx)

	errCh := make(chan error, 3)
	if clusterID != nil {
		cs := cluster.NewServer(svc, log)
		go func() { errCh <- cs.Serve(bgCtx, cfg.Cluster.Listen, clusterID) }()
	}
	var redirectSrv *http.Server
	switch cfg.TLS.Mode {
	case "acme":
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(cfg.TLS.ACMEDomains...),
			Cache:      autocert.DirCache(cfg.TLS.ACMECache),
			Email:      cfg.TLS.ACMEEmail,
		}
		if httpSrv.TLSConfig.GetCertificate, err = withLocalCertificate(m.GetCertificate); err != nil {
			return fmt.Errorf("certificate for the health check: %w", err)
		}
		httpSrv.TLSConfig.NextProtos = append([]string{"h2", "http/1.1"}, httpSrv.TLSConfig.NextProtos...)
		httpSrv.TLSConfig.NextProtos = append(httpSrv.TLSConfig.NextProtos, "acme-tls/1")
		redirectSrv = newRedirectServer(cfg.TLS.HTTPRedirectListen, m.HTTPHandler(redirectHTTPS(cfg.BaseURL)))
		go func() { errCh <- serveTLS(httpSrv) }()
	case "file":
		if cfg.TLS.HTTPRedirectListen != "" {
			redirectSrv = newRedirectServer(cfg.TLS.HTTPRedirectListen, redirectHTTPS(cfg.BaseURL))
		}
		if httpSrv.TLSConfig.GetCertificate, err = certificateFiles(cfg.TLS.CertFile, cfg.TLS.KeyFile, log); err != nil {
			return err
		}
		go func() { errCh <- serveTLS(httpSrv) }()
	default:
		go func() { errCh <- httpSrv.ListenAndServe() }()
	}
	if redirectSrv != nil {
		go func() { errCh <- redirectSrv.ListenAndServe() }()
	}
	log.Info("web UI listening", "addr", cfg.Listen, "tls", cfg.TLS.Mode)

	select {
	case <-ctx.Done():
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	if redirectSrv != nil {
		_ = redirectSrv.Shutdown(shutdownCtx)
	}
	endMail() // which takes its time while the rest ends
	// Requests that kept the HTTP server waiting must not leave the
	// rest without time: the summary of left-out sign-in failures and the
	// record that this server runs are written after it.
	closeCtx, closeCancel := context.WithTimeout(core.BoundAudit(context.Background()), 10*time.Second)
	defer closeCancel()
	srv.Close(closeCtx)
	bgCancel()
	svc.Shutdown(closeCtx)
	return nil
}

// auditForwarder returns what audit.forward asks for, or nil.
func auditForwarder(cfg *config.Config, log *slog.Logger) (*auditfwd.Forwarder, error) {
	if cfg.Audit.Forward == "" {
		return nil, nil
	}
	t, err := config.ParseAuditTarget(cfg.Audit.Forward)
	if err != nil {
		return nil, fmt.Errorf("audit.forward %w", err)
	}
	f, err := auditfwd.New(t, cfg.Audit.CAFile, log)
	if err != nil {
		return nil, fmt.Errorf("audit.ca_file: %w", err)
	}
	if t.Plain() {
		log.Warn("the audit log is forwarded without encryption, with usernames and addresses: use tls:// unless the network to the log server is trusted", "target", t.String())
	}
	log.Info("the audit log is forwarded", "target", t.String())
	return f, nil
}

// newRunner returns the command runner for firewall rules: one that runs
// nothing with the mock device. With a real device it also turns IP forwarding on
// when configured.
func newRunner(cfg *config.Config, log *slog.Logger) firewall.Runner {
	if cfg.WireGuard.Implementation == "mock" {
		run := firewall.NewMemoryRunner()
		return func(ctx context.Context, stdin, name string, args ...string) (string, error) {
			log.Debug("mock firewall", "cmd", name, "args", args)
			return run(ctx, stdin, name, args...)
		}
	}
	if cfg.WireGuard.EnableIPForwarding {
		core.EnableIPForwarding(log)
	}
	return firewall.ExecRunner
}

// runWorker serves the location this instance joined, with the
// configuration the main server sends. It has no database and no web UI:
// only a health endpoint on the loopback interface.
func runWorker(ctx context.Context, cfg *config.Config, log *slog.Logger, box *secure.Box, keyErr error) error {
	dev, err := wg.NewDevice(cfg.WireGuard.Implementation, cfg.WireGuard.Interface, filepath.Join(cfg.DataDir, "run"), cfg.WireGuard.ManageInterface, log)
	if err != nil {
		return err
	}
	if cfg.Cluster.JoinTokenGone {
		log.Warn("the file of the join token does not exist; the worker goes on with the location that it joined", "file", cfg.Cluster.JoinTokenFile)
	}
	w := &cluster.Worker{
		DataDir:        cfg.DataDir,
		Box:            box,
		KeyErr:         keyErr,
		Device:         dev,
		Applier:        &core.Applier{Device: dev, Firewall: firewall.NewManager(newRunner(cfg, log), log), Log: log},
		Implementation: cfg.WireGuard.Implementation,
		Version:        version,
		JoinToken:      cfg.Cluster.JoinToken,
		Main:           cfg.Cluster.Main,
		StatsInterval:  cfg.WireGuard.StatsInterval,
		Log:            log,
	}
	health := &http.Server{
		Addr:              healthAddr(cfg),
		Handler:           workerHealth(w),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	errCh := make(chan error, 1)
	go func() { errCh <- w.Run(ctx) }()
	// The worker keeps enforcing its configuration without the health
	// endpoint: exiting would leave its clients connected.
	if hl, err := net.Listen("tcp", health.Addr); err != nil {
		log.Error("the health endpoint cannot listen; the worker goes on without it", "addr", health.Addr, "err", err)
	} else {
		log.Info("worker health endpoint listening", "addr", health.Addr)
		go func() {
			if err := health.Serve(hl); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("the health endpoint stopped; the worker goes on without it", "addr", health.Addr, "err", err)
			}
		}()
	}
	runErr := waitRun(ctx, errCh, workerStopTimeout, log)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = health.Shutdown(shutdownCtx)
	log.Info("shutting down; WireGuard interface and firewall rules are left in place")
	return runErr
}

// linkLocal is the IPv6 link-local range, whose addresses name a host
// only together with an interface.
var linkLocal = netip.MustParsePrefix("fe80::/10")

// hasData reports whether the database has the data of a server, which needs
// the secret key that it had: a file with another one would look like it.
func hasData(ctx context.Context, cfg *config.Config) (bool, error) {
	st, _, err := store.OpenAsIs(ctx, cfg.Database.Driver, cfg.Database.DSN, cfg.DataDir)
	if errors.Is(err, store.ErrNoDatabase) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	defer st.Close()
	return core.HasServerKey(ctx, st)
}

// warnUpgrade logs which other servers recorded that they use a database that
// this version is about to upgrade: they may not know what it adds, and do
// not limit whom it limits. It does not refuse, as a server that was killed
// leaves its record.
func warnUpgrade(ctx context.Context, cfg *config.Config, log *slog.Logger) {
	st, schema, err := store.OpenAsIs(ctx, cfg.Database.Driver, cfg.Database.DSN, cfg.DataDir)
	if err != nil {
		return // there is none yet, or opening it fails next
	}
	defer st.Close()
	if schema >= store.SchemaVersion() {
		return
	}
	log.Info("upgrading the database", "from_schema", schema, "to_schema", store.SchemaVersion())
	all, err := st.Instances(ctx)
	if err != nil {
		log.Warn("cannot tell whether another server uses the database that is upgraded", "err", err)
	}
	for _, in := range all {
		if !core.Stopped(in) {
			log.Warn("the database is upgraded, and another server recorded that it uses it: stop every server of an earlier version, which may not apply all rules",
				"host", hostName(in), "pid", in.PID, "last_seen", time.Unix(in.At, 0).UTC().Format(time.RFC3339))
		}
	}
}

// warnTrustedProxies logs the trusted proxies that trust more, or less,
// than they seem to: a broad range, a link-local range without an
// interface, and an address whose interface this host does not have by
// that name (hasInterface), which is never trusted: a sender's interface
// is known by its name, never by its number.
func warnTrustedProxies(log *slog.Logger, cfg *config.Config, hasInterface func(string) bool) {
	for _, p := range cfg.TrustedProxyPrefixes() {
		if (p.Addr().Is4() && p.Bits() < 24) || (!p.Addr().Is4() && p.Bits() < 64) {
			log.Warn("broad trusted proxy range: anyone in it can set their client address with X-Forwarded-For; trust only the proxy's own address", "range", p)
		}
		if p.Overlaps(linkLocal) {
			log.Warn("link-local trusted proxy without an interface: a link-local sender is trusted only as an address with its interface, such as fe80::1%eth0", "range", p)
		}
	}
	for _, a := range cfg.TrustedProxyZoned() {
		if !hasInterface(a.Zone()) {
			log.Warn("trusted proxy on an interface this host does not have: it is never trusted; name the interface as the host does, such as fe80::1%eth0", "proxy", a, "interface", a.Zone())
		}
	}
}

// locationsIgnored says that the database is one of a distributed main server
// and cfg not that of one (see core.MainRestricted).
func locationsIgnored(ctx context.Context, cfg *config.Config, st *store.Store) (string, error) {
	if on, err := core.MainRestricted(ctx, cfg, st); err != nil || !on {
		return "", err
	}
	return "the data has locations, but distributed mode is off: no worker gets its configuration, and clients that may not use this server are not served; set WGSUI_CLUSTER_MODE=main", nil
}

// checkRoles warns of roles for single sign-on that do not exist. Instead of
// such a default role it is user, which new accounts got before too.
func checkRoles(log *slog.Logger, cfg *config.Config) {
	for i := range cfg.Auth.Providers {
		p := &cfg.Auth.Providers[i]
		if !rbac.ValidRole(p.DefaultRole) {
			log.Warn("the default_role of a single sign-on provider is none of admin, operator, user and viewer; user is used", "provider", p.ID, "role", p.DefaultRole)
			p.DefaultRole = rbac.RoleUser
		}
		for _, m := range p.RoleMappings {
			if !rbac.ValidRole(m.Value) {
				log.Warn("a role mapping of a single sign-on provider names none of the roles admin, operator, user and viewer: it lets people sign in, but gives them no role", "provider", p.ID, "claim", m.Claim, "role", m.Value)
			}
		}
	}
}

// hasInterface reports whether this host has a network interface named
// name.
func hasInterface(name string) bool {
	_, err := net.InterfaceByName(name)
	return err == nil
}

// workerStopTimeout bounds how long a stopping worker waits for Run, which
// disconnects its clients and saves the time spent without configuration
// as it returns. With the health endpoint's 3 s it stays within Docker's
// default stop timeout of 10 s.
const workerStopTimeout = 5 * time.Second

// waitRun returns Run's result from errCh. Once ctx is done it still waits
// for it, at most timeout: the process exits when runWorker returns, which
// would cut Run's disconnect and last save short.
func waitRun(ctx context.Context, errCh <-chan error, timeout time.Duration, log *slog.Logger) error {
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case err := <-errCh:
		return err
	case <-t.C:
		log.Error("the worker did not stop in time; its clients may still be connected until it starts again", "timeout", timeout)
		return nil
	}
}

// healthAddr is where a worker answers health checks: the loopback
// interface, on the port of the listen address.
func healthAddr(cfg *config.Config) string {
	_, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		port = "5000"
	}
	return net.JoinHostPort("127.0.0.1", port)
}

// withLocalCertificate answers a connection from this host that names no
// server, as the health check makes, with a certificate made for it, which
// nobody trusts: autocert has none for it.
func withLocalCertificate(next func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	of := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Now().AddDate(100, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, of, of, key.Public(), key)
	if err != nil {
		return nil, err
	}
	local := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		from, _ := h.Conn.RemoteAddr().(*net.TCPAddr)
		to, _ := h.Conn.LocalAddr().(*net.TCPAddr)
		if h.ServerName == "" && from != nil && to != nil && (from.IP.IsLoopback() || from.IP.Equal(to.IP)) {
			return local, nil
		}
		return next(h)
	}, nil
}

func workerHealth(w *cluster.Worker) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
		rw.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != "/healthz" {
			http.NotFound(rw, r)
			return
		}
		if err := w.Health(); err != nil {
			http.Error(rw, "unhealthy", http.StatusServiceUnavailable)
			return
		}
		_, _ = rw.Write([]byte("ok\n"))
	})
}

// serveTLS serves s with the certificates of its TLSConfig.
func serveTLS(s *http.Server) error {
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return err
	}
	return s.ServeTLS(ln, "", "")
}

// certificateFiles returns the certificate in the files, which are read again
// when one of them changed: something else renews them, and an old certificate
// that expires would keep everybody out. A pair that cannot be used, such as
// one of which only one file is written yet, leaves the last one in use.
func certificateFiles(cert, key string, log *slog.Logger) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
	look := func() (is [2]os.FileInfo) {
		for i, name := range []string{cert, key} {
			is[i], _ = os.Stat(name)
		}
		return is
	}
	same := func(a, b os.FileInfo) bool {
		if a == nil || b == nil {
			return a == nil && b == nil
		}
		return os.SameFile(a, b) && a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size()
	}
	was := look() // before they are read
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	var last atomic.Pointer[tls.Certificate]
	last.Store(&pair)
	var mu sync.Mutex                // held while the files are read
	looked, failed := time.Now(), "" // and why they could not be used then
	again := func() {
		is := look()
		// What kept them from being used, such as who may read them, need not
		// change the files.
		if failed == "" && same(is[0], was[0]) && same(is[1], was[1]) {
			return
		}
		was = is
		if pair, err := tls.LoadX509KeyPair(cert, key); err != nil {
			if failed != err.Error() {
				failed = err.Error()
				log.Error("the TLS certificate files changed, but cannot be used; the last certificate stays in use", "err", err)
			}
		} else {
			last.Store(&pair)
			failed = ""
			log.Info("the TLS certificate was read again, as its files changed")
		}
	}
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		if !mu.TryLock() {
			return last.Load(), nil
		}
		if d := time.Since(looked); d >= 0 && d < certificateEvery {
			mu.Unlock()
			return last.Load(), nil
		}
		looked = time.Now()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer mu.Unlock()
			again()
		}()
		// They may be on a network share whose server is gone.
		select {
		case <-done:
		case <-time.After(certificateWait):
		}
		return last.Load(), nil
	}, nil
}

// certificateEvery is how often the files of the certificate are looked at,
// when there are connections.
var certificateEvery = time.Second

// certificateWait is how long a connection waits for that.
const certificateWait = 2 * time.Second

func newRedirectServer(addr string, h http.Handler) *http.Server {
	if addr == "" {
		addr = ":80"
	}
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
}

// redirectHTTPS sends plain HTTP requests to HTTPS. With an https base_url
// it redirects to that host rather than to the request's Host header.
func redirectHTTPS(baseURL string) http.Handler {
	target := ""
	if u, err := url.Parse(baseURL); err == nil && u.Scheme == "https" && u.Host != "" {
		target = "https://" + u.Host
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uri := r.URL.RequestURI()
		if !strings.HasPrefix(uri, "/") { // it would become part of the host name
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		to := target
		if to == "" {
			host, _, err := net.SplitHostPort(r.Host)
			if err != nil {
				host = r.Host
			}
			to = "https://" + host
		}
		http.Redirect(w, r, to+uri, http.StatusMovedPermanently)
	})
}

// healthcheck probes the local /healthz endpoint (used by Docker HEALTHCHECK
// so the image needs no curl/wget).
func healthcheck() int {
	cfg, err := config.Load(os.Getenv("WGSUI_CONFIG"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := probe(cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func probe(cfg *config.Config) error {
	addr := healthAddr(cfg)
	// Anywhere but on every address, only that one answers.
	if host, _, err := net.SplitHostPort(cfg.Listen); err == nil && host != "" && !cfg.Worker() {
		if ip, err := netip.ParseAddr(host); err != nil || !ip.IsUnspecified() {
			addr = cfg.Listen
		}
	}
	scheme := "http"
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
	// A worker's health endpoint is plain HTTP on the loopback interface.
	if cfg.TLS.Mode != "none" && !cfg.Worker() {
		scheme = "https"
		// A probe of our own listener; the certificate is issued for the
		// public name, or made for this connection.
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec
	}
	client.Transport.(*http.Transport).DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", addr)
	}
	resp, err := client.Get(scheme + "://127.0.0.1/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the server at %s answers %s", addr, resp.Status)
	}
	return nil
}

// restrictDataPermissions removes group and other access from the data
// directory and the secrets in it (left over from older versions or created
// by hand), and warns when the key file named in the configuration
// (keyFile, "" for none) can be read by others: it is the administrator's
// file to fix, wherever it is.
func restrictDataPermissions(log *slog.Logger, dataDir, keyFile string) {
	paths := []string{dataDir, filepath.Join(dataDir, "secret.key")}
	for _, end := range []string{"", "-wal", "-shm", "-journal"} {
		paths = append(paths, filepath.Join(dataDir, "wireguard-simpleui.db"+end))
	}
	for _, p := range paths {
		if loose, err := secure.RestrictPermissions(p, true); err != nil {
			log.Warn("cannot restrict permissions", "path", p, "err", err)
		} else if loose {
			log.Warn("removed group and other access", "path", p)
		}
	}
	if keyFile != "" {
		if loose, _ := secure.RestrictPermissions(keyFile, false); loose {
			// The setting names the file; its path is left out of the log.
			log.Warn("the secret key file is readable by group or others; make the file named by secret_key_file readable by the service's user only")
		}
	}
}
