package cluster

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// StateFile holds a worker's identity and last snapshot in its data
// directory, sealed with the worker's own secret key.
const StateFile = config.WorkerStateFile

const aadState = "worker:state"

// Worker runs a worker server: it joins its location once, then keeps
// applying the snapshots the main server sends and reports back.
type Worker struct {
	DataDir string
	Box     *secure.Box
	// KeyErr says why there is no Box: the worker disconnects its clients
	// and stops, as with a state that it cannot read.
	KeyErr         error
	Device         wg.Device
	Applier        *core.Applier
	Implementation string
	Version        string
	// JoinToken joins the worker; a token it has not used before replaces
	// its current location.
	JoinToken string
	// Main replaces the main server's address from the token.
	Main          string
	StatsInterval time.Duration
	Log           *slog.Logger

	// Test hooks.
	now   func() time.Time
	mono  func() time.Duration
	boot  func() (string, time.Duration, bool)
	retry time.Duration
	tick  time.Duration
	// resumeCheck is how often the watchdog looks for a resume from
	// suspend.
	resumeCheck time.Duration
	// rulesCheck is how often it looks whether the firewall rules are
	// still there.
	rulesCheck time.Duration

	mu       sync.Mutex
	st       *workerState
	client   *http.Client
	lastKey  string // what was applied last
	serving  bool   // whether that served clients
	applied  string // hash of the snapshot applied, when it serves it
	applyErr error
	savedAt  int64 // LastContact as last saved
	// unsaved is set while a change of the state could not be saved; the
	// watchdog tries again.
	unsaved bool
	// contactMono is when the worker last got its configuration, on the
	// monotonic clock (haveContact), so a clock set back does not extend
	// the offline limit. At start it is the saved last contact.
	// contactBoot is the same on the boot clock of boot contactBootID,
	// which also runs while the host is suspended; "" where there is none.
	contactMono   time.Duration
	contactBoot   time.Duration
	contactBootID string
	haveContact   bool
	// answer is when that configuration arrived (with haveContact). The
	// offline time counts from when its request was sent, but is saved
	// only once no answer came for offlineSaveAfter, so answers that are
	// slow on the way do not make every poll save it.
	answer stamp
	// revokedMono is when this run was last refused by the main server,
	// on the monotonic clock (haveRevoked): the answer to a request sent
	// before does not undo the refusal.
	revokedMono time.Duration
	haveRevoked bool
	// ends is when the first client served now stops being served, by its
	// expiry or the end of its sign-in; 0: none does.
	ends        int64
	failingFrom time.Time
	lastLog     time.Time
	// kick asks for a status report now, after a change was applied.
	kick chan struct{}

	// removed are the last statistics of removed peers that the main server
	// has not confirmed yet, numbered by removals since the start, run.
	removed  []removedStat
	removals int64
	reports  int64 // sent since the start
	run      string
}

type workerState struct {
	Location string `json:"location"`
	Name     string `json:"name"`
	Main     string `json:"main"`
	MainCert []byte `json:"main_cert"`
	TLSKey   []byte `json:"tls_key"` // Ed25519 seed
	TLSCert  []byte `json:"tls_cert"`
	WGKey    string `json:"wg_key"`
	Token    string `json:"token"` // SHA-256 of the join token used
	// LastContact is when the worker last got its configuration from the
	// main server (Unix seconds); the offline limit counts from it.
	LastContact int64 `json:"last_contact"`
	// MainTime is the same moment by the main server's clock, at the
	// earliest; 0 when its answer had no date. Clients expire by it when
	// the worker's own clock was behind when the configuration came.
	MainTime int64 `json:"main_time,omitempty"`
	// OfflineFor is how long the worker had run without its configuration
	// when it last saved the state (seconds, by the monotonic and the boot
	// clock), so a clock set back before a restart does not extend the
	// offline limit.
	// It is saved ahead (offlineSaveEvery) and counts after a reboot.
	OfflineFor int64 `json:"offline_for,omitempty"`
	// BootID and BootTime say when the state was saved, by the kernel's
	// boot clock (CLOCK_BOOTTIME, nanoseconds), which cannot be set and
	// runs on while the worker is stopped or killed; OfflineAt is how long
	// the worker had then run without its configuration (nanoseconds). A
	// start in the same boot counts all the time since as offline, whatever
	// the wall clock says.
	BootID    string         `json:"boot_id,omitempty"`
	BootTime  int64          `json:"boot_time,omitempty"`
	OfflineAt int64          `json:"offline_at,omitempty"`
	Snapshot  *core.Snapshot `json:"snapshot,omitempty"`
	Hash      string         `json:"hash,omitempty"`
	Revoked   bool           `json:"revoked,omitempty"`
	// Pending is set when the worker joined again: until the first
	// configuration of its new location arrives, it serves no clients.
	Pending bool `json:"pending,omitempty"`
}

// processStart is the reference of monotonic.
var processStart = time.Now()

// monotonic reads a clock that only moves forward, unlike the wall clock.
func (w *Worker) monotonic() time.Duration {
	if w.mono != nil {
		return w.mono()
	}
	return time.Since(processStart)
}

func (w *Worker) clock() time.Time {
	if w.now != nil {
		return w.now()
	}
	return time.Now()
}

// bootClock returns the ID of the running boot and the time since it
// started, suspend included; ok is false where there is no such clock.
func (w *Worker) bootClock() (id string, since time.Duration, ok bool) {
	if w.boot != nil {
		return w.boot()
	}
	return systemBoot()
}

func tokenHash(t string) string {
	h := sha256.Sum256([]byte(strings.TrimSpace(t)))
	return hex.EncodeToString(h[:])
}

func (w *Worker) statePath() string { return filepath.Join(w.DataDir, StateFile) }

func (w *Worker) load() (*workerState, error) {
	b, err := os.ReadFile(w.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	plain, err := w.Box.Open(strings.TrimSpace(string(b)), aadState)
	if err != nil {
		return nil, fmt.Errorf("cluster: cannot decrypt the worker state; is the secret key correct? If the file is damaged, %s", w.anew())
	}
	st := &workerState{}
	if err := json.Unmarshal(plain, st); err != nil {
		return nil, fmt.Errorf("cluster: invalid worker state (%w): %s", err, w.anew())
	}
	if len(st.TLSKey) != ed25519.SeedSize || !wg.ValidKey(st.WGKey) {
		return nil, errors.New("cluster: invalid worker state: " + w.anew())
	}
	// A last contact in the future was recorded with a clock that was
	// ahead: it says nothing about how long ago it was, so the offline
	// limit counts as passed until the configuration arrives again.
	if st.LastContact > w.clock().Unix()+futureContact {
		w.Log.Warn("the last contact with the main server is dated in the future; serving no clients until it answers", "last_contact", time.Unix(st.LastContact, 0))
		st.LastContact = 0
	}
	return st, nil
}

// anew says what helps when the state is lost.
func (w *Worker) anew() string { return Anew(w.statePath()) }

// Anew says how a worker goes on without its state, the file path. That is not
// deleted: with it goes the WireGuard key, and it may turn out to be good.
func Anew(path string) string {
	return "move " + path + " away and join again with a new token; the server then has a new WireGuard key, and its clients need new configurations"
}

// futureContact is how far in the future a saved last contact may lie
// (clock adjustments) before it counts as unknown.
const futureContact = 5 * 60

// save writes the state atomically (call with mu held).
func (w *Worker) save() error {
	w.st.BootID, w.st.BootTime, w.st.OfflineAt = "", 0, 0
	if id, since, ok := w.bootClock(); ok {
		w.st.BootID, w.st.BootTime, w.st.OfflineAt = id, int64(since), int64(w.offlineTime())
	}
	b, err := json.Marshal(w.st)
	if err != nil {
		return err
	}
	sealed, err := w.Box.Seal(b, aadState)
	if err != nil {
		return err
	}
	tmp := w.statePath() + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(sealed + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, w.statePath()); err != nil {
		return err
	}
	w.savedAt = w.st.LastContact
	return nil
}

func (w *Worker) mainAddress(st *workerState) string {
	if w.Main != "" {
		return w.Main
	}
	return st.Main
}

func newClient(mainCert []byte, id *Identity) (*http.Client, error) {
	cert, err := x509.ParseCertificate(mainCert)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      pool,
			ServerName:   ServerName,
			Certificates: []tls.Certificate{id.TLSCertificate()},
		},
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: longPoll + 20*time.Second,
		IdleConnTimeout:       2 * time.Minute,
		MaxIdleConnsPerHost:   2,
	}
	return &http.Client{Transport: tr, Timeout: clientTimeout}, nil
}

// clientTimeout bounds a request to the main server, its answer included.
const clientTimeout = longPoll + 40*time.Second

// errRefused is a refusal by the main server that retrying will not fix.
type errRefused struct{ msg string }

func (e *errRefused) Error() string { return "the main server refused: " + e.msg }

// answer is a response of the main server with its body, read before
// w.mu is taken: a body that stalls must not hold the lock, which the
// watchdog needs to save the time without configuration and to enforce
// the offline limit.
type answer struct {
	code   int
	status string
	body   []byte
	err    error     // reading the body failed
	date   time.Time // when the main server sent it, by its clock; zero if not given
}

// maxErrorBody bounds a response other than a snapshot.
const maxErrorBody = 4 << 10

// maxReportError bounds the error in a worker's report. The main server keeps
// only its beginning, and refuses a report with a very long one.
const maxReportError = 4 << 10

// readAnswer reads resp's body, at most maxConfigBody for a snapshot (200)
// and maxErrorBody otherwise.
func readAnswer(resp *http.Response) answer {
	limit := int64(maxErrorBody)
	if resp.StatusCode == http.StatusOK {
		limit = maxConfigBody
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = fmt.Errorf("the response is larger than %d bytes", limit)
	}
	date, _ := http.ParseTime(resp.Header.Get("Date"))
	return answer{code: resp.StatusCode, status: resp.Status, body: b, err: err, date: date}
}

func (a answer) decode(v any) error {
	if a.err != nil {
		return a.err
	}
	return json.Unmarshal(a.body, v)
}

// errorText is the error the main server gave, or else the status.
func (a answer) errorText() string {
	var e errorResponse
	if a.decode(&e) == nil && e.Error != "" {
		return e.Error
	}
	return a.status
}

func readError(resp *http.Response) string { return readAnswer(resp).errorText() }

// join uses the join token. A worker that joined before keeps its
// WireGuard key, so it can rejoin without changing it.
func (w *Worker) join(ctx context.Context, old *workerState) (*workerState, error) {
	t, err := DecodeToken(w.JoinToken)
	if err != nil {
		return nil, &errRefused{err.Error()}
	}
	id, err := NewIdentity(false)
	if err != nil {
		return nil, err
	}
	st := &workerState{Main: t.Address, MainCert: t.Cert, TLSKey: id.Key.Seed(), TLSCert: id.Cert, Token: tokenHash(w.JoinToken)}
	if old != nil {
		st.WGKey = old.WGKey
		// The interface still serves the clients of the old snapshot: it
		// is kept to serve none of them until the new one arrives.
		st.Snapshot, st.Pending = old.Snapshot, old.Snapshot != nil
	} else {
		kp, err := wg.GenerateKeyPair()
		if err != nil {
			return nil, err
		}
		st.WGKey = kp.Private
	}
	pub, err := wg.PublicKey(st.WGKey)
	if err != nil {
		return nil, err
	}
	client, err := newClient(t.Cert, id)
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(joinRequest{Secret: t.Secret, PublicKey: pub, Implementation: w.Implementation, Version: w.Version})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+w.mainAddress(st)+pathJoin, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden, http.StatusBadRequest:
		return nil, &errRefused{readError(resp)}
	default:
		return nil, errors.New(readError(resp))
	}
	var jr joinResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJoinBody)).Decode(&jr); err != nil {
		return nil, err
	}
	st.Location, st.Name, st.LastContact, st.MainTime = jr.Location, jr.Name, w.clock().Unix(), 0
	return st, nil
}

// errNoKey is what the log says for KeyErr, whose text names the file: that is
// for the caller, who gets it.
var errNoKey = errors.New("there is no usable secret key")

// Run joins if needed and serves until ctx is done. If it fails, it
// disconnects every client first: a worker that is not running must not
// keep serving them.
func (w *Worker) Run(ctx context.Context) error {
	if w.KeyErr != nil {
		w.dropOnError(errNoKey)
		return w.KeyErr
	}
	return w.joinAndServe(ctx)
}

func (w *Worker) joinAndServe(ctx context.Context) (err error) {
	defer func() {
		if err != nil {
			w.dropOnError(err)
		}
	}()
	if w.retry == 0 {
		w.retry = time.Second
	}
	if w.tick == 0 {
		w.tick = 30 * time.Second
	}
	if w.resumeCheck == 0 {
		w.resumeCheck = time.Second
	}
	if w.rulesCheck == 0 {
		w.rulesCheck = core.RulesInterval
	}
	if w.StatsInterval <= 0 {
		w.StatsInterval = 10 * time.Second
	}
	w.kick = make(chan struct{}, 1)
	w.run = secure.RandomID()
	st, err := w.load()
	if err != nil {
		return err
	}
	if w.JoinToken != "" && (st == nil || st.Token != tokenHash(w.JoinToken)) {
		for {
			// A worker that has not joined serves no clients, and a new
			// token moves a worker that has: it serves none of its clients
			// while it joins. Before each attempt, so that clients added
			// to its interface since the last one are disconnected too.
			w.mu.Lock()
			if st == nil {
				w.dropUnconfigured(ctx, applyForce)
			} else {
				w.st = st
				pending := st.Pending
				st.Pending = true
				w.reconcile(ctx, applyForce)
				st.Pending = pending
			}
			w.mu.Unlock()
			nst, err := w.join(ctx, st)
			if err == nil {
				w.Log.Info("joined the location", "location", nst.Name, "main", w.mainAddress(nst))
				st = nst
				break
			}
			var refused *errRefused
			if errors.As(err, &refused) {
				if st == nil {
					return fmt.Errorf("cluster: joining failed: %w", err)
				}
				w.Log.Error("joining with the new token failed; this worker stays in its location", "err", err)
				break
			}
			w.Log.Warn("cannot reach the main server to join; retrying", "err", err)
			select {
			case <-ctx.Done():
				w.dropOnStop()
				return nil
			case <-time.After(5 * w.retry):
			}
		}
	}
	if st == nil {
		return errors.New("cluster: this worker has not joined a location yet: set WGSUI_CLUSTER_JOIN_TOKEN to a join token from the main server")
	}
	id := &Identity{Key: ed25519.NewKeyFromSeed(st.TLSKey), Cert: st.TLSCert}
	if err := id.check(); err != nil {
		return err
	}
	client, err := newClient(st.MainCert, id)
	if err != nil {
		return err
	}
	if _, _, ok := w.bootClock(); !ok {
		w.Log.Warn("the host's boot clock cannot be read: the time this worker is stopped or killed, or the host is suspended, counts toward its offline limit only by the time it saved and the system clock")
	}
	w.mu.Lock()
	w.st, w.client = st, client
	w.startOffline()
	// Saved before anything is applied: a worker that cannot save its
	// state stops without serving its clients, even for a moment.
	err = w.save()
	if err == nil {
		w.reconcile(ctx, applyForce)
	}
	w.mu.Unlock()
	if err != nil {
		return fmt.Errorf("cluster: save the worker state: %w", err)
	}

	var loops sync.WaitGroup
	loops.Add(2)
	go func() { defer loops.Done(); w.statusLoop(ctx) }()
	go func() { defer loops.Done(); w.watchdog(ctx) }()
	w.configLoop(ctx)
	loops.Wait()
	w.dropOnStop()
	w.mu.Lock()
	if off := w.offline(); off > w.st.OfflineFor {
		w.st.OfflineFor = off
		w.persist()
	} else if w.unsaved {
		// A change whose save failed (a resume, a refusal) is saved now,
		// even when the time saved ahead already covers the time offline.
		w.persist()
	}
	w.mu.Unlock()
	return nil
}

// startOffline sets how long the worker has been without its
// configuration as it starts (mu held). The offline limit then counts on
// the monotonic clock, so a clock set back while it runs does not extend
// it. Within the same boot, the boot clock counts all the time since the
// last save, also while the worker was stopped or killed, so a clock set
// back while it was stopped does not either. After a reboot, the time
// saved ahead counts; the wall clock counts in every case, when it says
// more.
func (w *Worker) startOffline() {
	st := w.st
	if st.LastContact <= 0 {
		return
	}
	ago := time.Duration(max(w.clock().Unix()-st.LastContact, 0)) * time.Second
	id, now, ok := w.bootClock()
	switch {
	case !ok || st.BootID == "" || st.BootID != id:
		ago = max(ago, time.Duration(st.OfflineFor)*time.Second)
	case now < time.Duration(st.BootTime) || st.OfflineAt < 0:
		// The boot clock went back: how long ago the save was is unknown,
		// so the offline limit counts as passed until the configuration
		// arrives again.
		w.Log.Warn("the boot clock is behind the last save of the worker state; serving no clients until the main server answers")
		st.LastContact = 0
		return
	default:
		ago = max(ago, time.Duration(st.OfflineAt)+now-time.Duration(st.BootTime))
	}
	w.markContact(ago)
	// Saved offlineSaveEvery ahead, as saveOffline does, for a start after
	// a reboot: a run that ends before the next save, even by a power cut,
	// still counts.
	st.OfflineFor = int64((ago+time.Second-1)/time.Second) + offlineSaveEvery
}

// stopDropTimeout bounds how long a stopping worker tries to disconnect
// its clients, within the time the binary waits for Run.
const stopDropTimeout = 3 * time.Second

// dropPeers disconnects every client of this worker, whose key is that of
// w.st if it has one.
func (w *Worker) dropPeers(ctx context.Context) error {
	var public string
	if w.st != nil {
		public, _ = wg.PublicKey(w.st.WGKey)
	}
	return w.Applier.DropPeers(ctx, public)
}

// dropOnStop disconnects every client of a worker that stops: with no
// process left to enforce the offline limit or a removal on the main
// server, the interface must not go on serving them, whoever added them.
// The interface and its firewall rules stay, as for a worker that serves
// no clients.
func (w *Worker) dropOnStop() {
	ctx, cancel := context.WithTimeout(context.Background(), stopDropTimeout)
	defer cancel()
	if err := w.dropPeers(ctx); err != nil {
		w.Log.Error("the worker stops and could not disconnect its clients", "err", err)
		return
	}
	w.Log.Info("the worker stops; its clients were disconnected")
}

// dropOnError disconnects every client of a worker that stops because of
// err.
func (w *Worker) dropOnError(err error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if derr := w.dropPeers(ctx); derr != nil {
		w.Log.Error("the worker stops and could not disconnect its clients", "err", err, "disconnect_err", derr)
		return
	}
	w.Log.Error("the worker stops; its clients were disconnected", "err", err)
}

// desired returns the snapshot to run now: the main server's, without
// clients once the worker was removed, joined again and has not received
// its new configuration yet, or has not received its configuration for
// longer than its offline limit (call with mu held).
func (w *Worker) desired() (*core.Snapshot, bool) {
	if w.st.Snapshot == nil {
		return nil, false
	}
	snap := *w.st.Snapshot
	limit := snap.OfflineLimit
	if limit <= 0 {
		limit = 24 * 3600
	}
	since := w.clock().Unix() - w.st.LastContact
	if w.haveContact {
		since = max(since, int64(w.offlineTime()/time.Second))
	}
	// A last contact that is not known (0: dated in the future, or saved
	// on a boot clock that is now behind) counts as past the limit
	// whatever the clock says, also one near 1970.
	cut := w.st.Revoked || w.st.Pending || w.st.LastContact <= 0 || since > limit
	if cut {
		snap.Enabled = false
		snap.Peers = nil
	}
	return &snap, !cut
}

// planTime returns the time clients expire by (mu held): the wall clock,
// or the time of the last contact, by the worker's clock or the main
// server's, plus the time the worker has run without its configuration
// since, by the monotonic and boot clocks, whichever is the latest. A wall
// clock set back or stopped, also before the main server was cut off, does
// not keep serving a client whose access has expired, as it does not extend
// the offline limit.
func (w *Worker) planTime() time.Time {
	now := w.clock()
	if w.haveContact && w.st.LastContact > 0 {
		contact := max(w.st.LastContact, w.st.MainTime)
		if t := time.Unix(contact, 0).Add(w.offlineTime()); t.After(now) {
			return t
		}
	}
	return now
}

// noteDate records when the request sent at was sent by the main server's
// clock (mu held), from the date of its answer: the answer was dated after
// the request was sent and before now, so that is no later than the date
// less the time since, and clients never expire early by it.
func (w *Worker) noteDate(date time.Time, at stamp) {
	w.st.MainTime = 0
	if !date.IsZero() {
		w.st.MainTime = max(date.Add(-w.since(at)).Unix(), 0)
	}
}

// How reconcile applies the desired snapshot.
const (
	// applyChanged applies it when it differs from what was applied.
	applyChanged = iota
	// applyRetry also applies it again after an error.
	applyRetry
	// applyForce always applies it.
	applyForce
)

// reconcile applies the desired snapshot as how says (call with mu held).
// A status report follows when what runs, or its error, changed.
func (w *Worker) reconcile(ctx context.Context, how int) {
	snap, serving := w.desired()
	if snap == nil {
		w.dropUnconfigured(ctx, how)
		return
	}
	plan, err := core.PlanFromSnapshot(snap, w.Implementation, w.planTime(), w.Log)
	w.ends = 0
	if err != nil {
		w.applyErr = fmt.Errorf("the main server sent an invalid configuration: %w", err)
		w.Log.Error("not applying the configuration", "err", err)
		// A configuration that cannot be planned (one saved by an earlier
		// version with laxer checks: the main server's are checked when
		// they arrive) serves nobody, within the offline limit too: the
		// clients are disconnected, and again when forced, so a peer left
		// by an earlier run, or added to the interface since, goes too.
		if w.serving || w.lastKey != keyDropped || how == applyForce {
			if err := w.dropPeers(ctx); err != nil {
				w.Log.Error("disconnecting the clients failed", "err", err)
				return
			}
			if w.serving || w.lastKey != keyDropped {
				w.Log.Error("clients were disconnected")
			}
			w.lastKey, w.serving, w.applied = keyDropped, false, ""
		}
		return
	}
	w.ends = plan.Ends
	key := fmt.Sprint(w.st.Hash, serving, plan.PeerIDs)
	if key == w.lastKey && how != applyForce && (how == applyChanged || w.applyErr == nil) {
		return
	}
	if !serving && w.serving {
		if w.st.Revoked {
			w.Log.Error("the main server no longer knows this worker; its clients were disconnected")
		} else {
			w.Log.Error("no contact with the main server for longer than the offline limit; clients were disconnected", "limit", time.Duration(snap.OfflineLimit)*time.Second)
		}
	}
	oldKey, oldErr := w.lastKey, errText(w.applyErr)
	w.applyErr = w.Applier.Apply(ctx, plan, w.st.WGKey)
	w.lastKey, w.serving = key, serving
	if key != oldKey || errText(w.applyErr) != oldErr {
		select {
		case w.kick <- struct{}{}:
		default:
		}
	}
	if w.applyErr != nil {
		w.Log.Error("applying the configuration failed", "err", w.applyErr)
		w.applied = ""
		// Apply removes the clients that must go even when it fails; a
		// worker that must not serve makes sure none is left.
		if !serving {
			if err := w.dropPeers(ctx); err != nil {
				w.Log.Error("disconnecting the clients failed", "err", err)
			}
		}
	} else if serving {
		w.applied = w.st.Hash
	} else {
		w.applied = ""
	}
}

// dropUnconfigured makes sure a worker without a configuration serves no
// clients, also none that an earlier server or worker left on the
// interface, as reconcile does with how (mu held). A failure is retried by
// the watchdog and reported by Health.
func (w *Worker) dropUnconfigured(ctx context.Context, how int) {
	if w.lastKey == keyDropped && w.applyErr == nil && how != applyForce {
		return
	}
	if err := w.dropPeers(ctx); w.Applier.Foreign() {
		if errText(err) != errText(w.applyErr) {
			w.Log.Error("the worker has no configuration yet, and will not be able to apply it", "err", err)
		}
		w.applyErr = err
		return
	} else if err != nil {
		w.applyErr = fmt.Errorf("disconnecting the clients failed: %w", err)
		w.Log.Error("the worker has no configuration yet and could not disconnect the clients on its interface", "err", err)
		return
	}
	w.lastKey, w.serving, w.applied, w.applyErr = keyDropped, false, "", nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// keyDropped is lastKey once the clients were disconnected without a plan.
const keyDropped = "dropped"

// contact records a successful exchange with the main server (mu held).
// Only an exchange of the configuration (config) counts for the offline
// limit: the worker then knows it runs what the main server wants, as of
// when the request was sent (at).
func (w *Worker) contact(ctx context.Context, config bool, at stamp) {
	if !w.failingFrom.IsZero() {
		w.Log.Info("the main server is reachable again")
		w.failingFrom = time.Time{}
	}
	if config {
		if w.noteContact(at) {
			w.persist()
		}
		// The contact time is saved at most every ten minutes.
		if w.st.LastContact-w.savedAt >= 600 {
			w.persist()
		}
	}
	w.reconcile(ctx, applyChanged)
}

// noteContact records an exchange of the configuration whose request was
// sent at (mu held): a refusal this run took after it was sent stands. It
// reports whether the state changed beyond the contact time.
//
// The time without configuration then counts from at. Where that is
// already offlineSaveAfter plus clientTimeout, which no answer to a request
// that was not held across a suspend reaches, it stays saved, ahead as
// saveOffline saves it: an answer held across a suspend and delivered
// after the watchdog saved the time suspended does not undo that save.
func (w *Worker) noteContact(at stamp) bool {
	w.st.LastContact = at.wall.Unix()
	w.markContactAt(at)
	w.answer = w.stampNow()
	revoked := w.st.Revoked && w.haveRevoked && at.mono <= w.revokedMono
	var offlineFor int64
	if off := w.offline(); off >= offlineSaveAfter+int64(clientTimeout/time.Second) {
		offlineFor = off + offlineSaveEvery
	}
	if w.st.Revoked != revoked || w.st.OfflineFor != offlineFor {
		w.st.Revoked, w.st.OfflineFor = revoked, offlineFor
		return true
	}
	return false
}

// failed logs a failed exchange, at most every ten minutes.
func (w *Worker) failed(err error) {
	now := w.clock()
	if w.failingFrom.IsZero() {
		w.failingFrom = now
	}
	if now.Sub(w.lastLog) >= 10*time.Minute {
		w.lastLog = now
		w.Log.Warn("cannot reach the main server; clients keep their connection for the offline limit", "err", err, "since", w.failingFrom)
	}
}

// revoke disconnects every client: the main server says this worker is not
// part of the setup any more (mu held).
func (w *Worker) revoke(ctx context.Context) {
	w.revokedMono, w.haveRevoked = w.monotonic(), true
	if !w.st.Revoked || w.unsaved {
		w.st.Revoked = true
		w.persist()
	}
	w.reconcile(ctx, applyChanged)
}

// offlineSaveAfter is how long the worker runs without an answer with its
// configuration before it saves the time it has run without it, then every
// offlineSaveEvery: while the main server answers, the time since the last
// answer stays below, at most one long poll and the time an answer takes.
// It is saved too once the time without configuration (which counts from
// when the last answered request was sent) passes offlineSaveAfter plus
// clientTimeout: answered requests stay below that, however slow, and a
// suspend ended by an answer held across it is saved when the watchdog
// notices the resume, within about a second, or with the answer, which
// keeps it saved (noteContact) if it comes after that.
// Once saved, also by a start without contact, it is saved whenever the
// time saved ahead is reached. It is also saved when the worker starts and
// stops. Within a boot, a worker that is killed loses none of it: the boot
// clock counts the time since the last save. After an unclean reboot the
// time saved ahead counts, which loses at most the unsaved start of an
// offline period: offlineSaveAfter, plus the time the last answer took
// (up to clientTimeout, as an answer held on the way cannot be told from a
// slow one before then), plus one watchdog tick, about 4 minutes in all.
// A suspend adds about a second to that: the watchdog saves the time
// suspended as soon as it notices the resume, also when an earlier write
// of the state failed.
const (
	offlineSaveAfter = 2 * 60
	offlineSaveEvery = 30
)

// stamp is a moment on the worker's clocks: the wall clock, the monotonic
// clock and, where there is one, the boot clock of boot bootID.
type stamp struct {
	wall   time.Time
	mono   time.Duration
	bootID string
	boot   time.Duration
}

// stampNow returns the current moment on the worker's clocks.
func (w *Worker) stampNow() stamp {
	s := stamp{wall: w.clock(), mono: w.monotonic()}
	if id, since, ok := w.bootClock(); ok {
		s.bootID, s.boot = id, since
	}
	return s
}

// markContact records that the worker got its configuration ago (mu held).
func (w *Worker) markContact(ago time.Duration) {
	at := w.stampNow()
	at.mono -= ago
	at.boot -= ago
	w.markContactAt(at)
}

// markContactAt records that the worker got its configuration as of at,
// on the monotonic clock and, where there is one, on the boot clock (mu
// held).
func (w *Worker) markContactAt(at stamp) {
	w.contactMono, w.haveContact = at.mono, true
	w.contactBootID, w.contactBoot = at.bootID, at.boot
	w.answer = at
}

// offlineTime returns how long the worker has run without its
// configuration (mu held): by the monotonic clock, which a clock set back
// does not move, and by the boot clock where there is one, which also
// counts the time the host was suspended.
func (w *Worker) offlineTime() time.Duration {
	if !w.haveContact {
		return 0
	}
	return w.since(stamp{mono: w.contactMono, boot: w.contactBoot, bootID: w.contactBootID})
}

// since returns the time since at by the monotonic clock, or by the boot
// clock where at has one of this boot and it says more (mu held).
func (w *Worker) since(at stamp) time.Duration {
	d := w.monotonic() - at.mono
	if at.bootID != "" {
		if id, now, ok := w.bootClock(); ok && id == at.bootID {
			d = max(d, now-at.boot)
		}
	}
	return d
}

// offline returns offlineTime in seconds (mu held).
func (w *Worker) offline() int64 { return int64(w.offlineTime() / time.Second) }

// saveOffline saves how long the worker has run without its configuration
// (mu held).
func (w *Worker) saveOffline() {
	if !w.haveContact {
		return
	}
	off := w.offline()
	quiet := int64(w.since(w.answer) / time.Second)
	due := quiet >= offlineSaveAfter || off >= offlineSaveAfter+int64(clientTimeout/time.Second)
	if off >= w.st.OfflineFor && (w.st.OfflineFor > 0 || due) {
		w.st.OfflineFor = off + offlineSaveEvery
		w.persist()
	}
}

// persist saves the state, or marks it unsaved so that the watchdog tries
// again (mu held).
func (w *Worker) persist() {
	if err := w.save(); err != nil {
		if !w.unsaved {
			w.Log.Error("saving the worker state failed; trying again", "err", err)
		}
		w.unsaved = true
		return
	}
	if w.unsaved {
		w.Log.Info("the worker state was saved")
	}
	w.unsaved = false
}

func (w *Worker) sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (w *Worker) configLoop(ctx context.Context) {
	backoff := w.retry
	// Until it has its configuration, a run asks without the hash it has,
	// so the main server answers at once rather than at the end of a long
	// poll: a short run that reaches it still gets its contact.
	fresh := true
	for ctx.Err() == nil {
		w.mu.Lock()
		have, client, addr := w.st.Hash, w.client, w.mainAddress(w.st)
		w.mu.Unlock()
		if fresh {
			have = ""
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+pathConfig+"?"+paramLists+"=1&"+paramLimits+"=1&have="+url.QueryEscape(have), nil)
		if err != nil {
			w.Log.Error("invalid main server address", "err", err)
			return
		}
		// The answer says what the main server wanted when it got the
		// request, at the earliest: the contact counts from when it was
		// sent, so an answer held on the way, also while the host was
		// suspended, does not count as newer than it is.
		at := w.stampNow()
		resp, err := client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			w.mu.Lock()
			w.failed(err)
			w.mu.Unlock()
			if !w.sleep(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 60*w.retry)
			continue
		}
		a := readAnswer(resp)
		resp.Body.Close()
		ok := w.handleConfig(ctx, a, at)
		switch {
		case ok:
			backoff, fresh = w.retry, false
		case a.code == http.StatusUnauthorized:
			if !w.sleep(ctx, 300*w.retry) {
				return
			}
		default:
			if !w.sleep(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, 60*w.retry)
		}
	}
}

// maxConfigBody bounds a snapshot from the main server.
const maxConfigBody = 64 << 20

// handleConfig takes the main server's answer to a config request sent at;
// it reports whether the worker now has its current configuration. The
// snapshot is decoded and checked before w.mu is taken, as its body was
// read: neither may hold up the watchdog.
func (w *Worker) handleConfig(ctx context.Context, a answer, at stamp) bool {
	var cr configResponse
	var invalid, unusable error
	if a.code == http.StatusOK {
		if err := a.decode(&cr); err != nil || cr.Snapshot == nil || cr.Hash == "" {
			invalid = fmt.Errorf("invalid configuration response: %v", err)
		} else if _, err := core.PlanFromSnapshot(cr.Snapshot, w.Implementation, w.clock(), slog.New(slog.DiscardHandler)); err != nil {
			unusable = fmt.Errorf("the main server sent an invalid configuration: %w", err)
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	switch a.code {
	case http.StatusOK:
		if invalid != nil {
			w.failed(invalid)
			return false
		}
		// A configuration this worker cannot apply is not taken: it keeps
		// the last one, and the offline limit runs on.
		if unusable != nil {
			w.applyErr = unusable
			w.failed(w.applyErr)
			return false
		}
		w.st.Snapshot, w.st.Hash, w.st.Pending = cr.Snapshot, cr.Hash, false
		w.noteDate(a.date, at)
		// Saved now, with the contact, or again by the watchdog: after a
		// restart without the main server, the worker must not serve the
		// configuration before, nor count the time before the contact.
		w.noteContact(at)
		w.persist()
		w.contact(ctx, true, at)
		return true
	case http.StatusNoContent:
		w.noteDate(a.date, at)
		w.contact(ctx, true, at)
		return true
	case http.StatusUnauthorized:
		w.Log.Error("the main server refused this worker", "reason", a.errorText())
		w.revoke(ctx)
	default:
		w.failed(errors.New(a.errorText()))
	}
	return false
}

// statusLoop reports at the start, after each change it applied, and
// every StatsInterval.
func (w *Worker) statusLoop(ctx context.Context) {
	t := time.NewTicker(w.StatsInterval)
	defer t.Stop()
	for {
		w.report(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-w.kick:
		}
	}
}

func (w *Worker) report(ctx context.Context) {
	var peers []peerStat
	at := time.Now().Unix()
	stats, removed, err := wg.Stats(ctx, w.Device)
	if err == nil && !w.Applier.Foreign() {
		for _, s := range stats {
			peers = append(peers, statOf(s))
		}
	} else {
		removed = nil
	}
	w.mu.Lock()
	for _, s := range removed {
		w.removals++
		w.removed = append(w.removed, removedStat{statOf(s), w.removals})
	}
	w.removed = w.removed[max(len(w.removed)-core.MaxReportRemoved, 0):]
	last := w.removals
	w.reports++
	sr := statusRequest{Version: w.Version, Implementation: w.Implementation, Applied: w.applied, Peers: peers, Time: at, Removed: w.removed, Run: w.run, Seq: w.reports}
	short := func(err error) string {
		if s := errText(err); len(s) > maxReportError {
			return strings.ToValidUTF8(s[:maxReportError], "")
		} else {
			return s
		}
	}
	sr.Error, sr.LimitsError = short(w.applyErr), short(w.Applier.Firewall.LimitsErr())
	client, addr := w.client, w.mainAddress(w.st)
	w.mu.Unlock()
	if sr.Peers == nil {
		sr.Peers = []peerStat{}
	}
	body, _ := json.Marshal(sr)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+pathStatus, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			w.mu.Lock()
			w.failed(err)
			w.mu.Unlock()
		}
		return
	}
	a := readAnswer(resp)
	resp.Body.Close()
	w.mu.Lock()
	defer w.mu.Unlock()
	switch a.code {
	case http.StatusNoContent:
		w.removed = slices.DeleteFunc(w.removed, func(r removedStat) bool { return r.N <= last })
		w.contact(ctx, false, stamp{})
	case http.StatusUnauthorized:
		w.revoke(ctx)
	case http.StatusConflict:
		if w.run == sr.Run {
			w.run, w.reports = secure.RandomID(), 0
			w.Log.Warn("the main server had later reports of this worker already, as when its host is set back to a snapshot; going on as if it was started again")
		}
	default:
		w.failed(errors.New(a.errorText()))
	}
}

// statOf returns the statistics s as they are reported.
func statOf(s wg.PeerStat) peerStat {
	p := peerStat{PublicKey: s.PublicKey, Endpoint: s.Endpoint, Rx: s.RxBytes, Tx: s.TxBytes}
	if !s.LatestHandshake.IsZero() {
		p.Handshake = s.LatestHandshake.Unix()
	}
	if !s.Added.IsZero() {
		p.Added = s.Added.Unix()
	}
	return p
}

// watchdog applies the offline limit and client expiry, and re-asserts the
// configuration every five minutes in case something else changed it. A
// client is disconnected within about a second of its end.
//
// It also does so within about a second of a resume from suspend: Go's
// timers run on the monotonic clock, which stands while the host sleeps,
// so the next tick could otherwise come up to a tick after the resume,
// and until then the time suspended (which the boot clock counts) would
// be neither saved nor applied. A resume shows as the boot clock running
// ahead of the monotonic clock.
func (w *Worker) watchdog(ctx context.Context) {
	n := 0
	var waited, unchecked time.Duration
	last := w.stampNow()
	for {
		step := min(w.tick-waited, w.resumeCheck)
		if !w.sleep(ctx, step) {
			return
		}
		waited += step
		unchecked += step
		now := w.stampNow()
		resumed := now.bootID != "" && now.bootID == last.bootID && (now.boot-last.boot)-(now.mono-last.mono) > time.Second
		last = now
		regular := waited >= w.tick
		w.mu.Lock()
		ended := w.ends > 0 && w.planTime().Unix() >= w.ends
		w.mu.Unlock()
		unrestored := false
		if unchecked >= w.rulesCheck {
			unchecked = 0
			lost := w.Applier.Lost(ctx)
			gone, err := w.Applier.RestoreRules(ctx)
			if gone {
				core.LogRestored(w.Log, err)
			}
			if err == nil {
				if gone, err := w.Applier.RestoreLimits(ctx); gone {
					core.LogLimitsRestored(w.Log, err)
				}
			}
			unrestored = lost || err != nil
		}
		if !regular && !resumed && !ended && !unrestored {
			continue
		}
		how := applyRetry
		if unrestored {
			how = applyForce
		}
		if regular {
			waited = 0
			if n++; n%10 == 0 {
				how = applyForce
			}
		}
		w.mu.Lock()
		// The time without configuration first, so that a state left
		// unsaved by a failed write is saved with it.
		w.saveOffline()
		if w.unsaved {
			w.persist()
		}
		w.reconcile(ctx, how)
		w.mu.Unlock()
	}
}

// Health returns the last error applying the configuration, or nil.
func (w *Worker) Health() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.st == nil {
		return errors.New("not started")
	}
	return w.applyErr
}
