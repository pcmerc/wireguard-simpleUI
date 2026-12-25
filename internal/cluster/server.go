package cluster

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// API paths. The version is in the path: a main server and its workers
// must speak the same one.
const (
	pathJoin   = "/v1/join"
	pathConfig = "/v1/config"
	pathStatus = "/v1/status"

	// paramLists is in the configuration request of a worker that reads
	// the lists of a snapshot; others get it without (see core.Snapshot).
	paramLists = "lists"
	// paramLimits is there when it takes Snapshot.Limits.
	paramLimits = "limits"
)

type joinRequest struct {
	Secret         []byte `json:"secret"`
	PublicKey      string `json:"public_key"`
	Implementation string `json:"implementation"`
	Version        string `json:"version"`
}

type joinResponse struct {
	Location string `json:"location"`
	Name     string `json:"name"`
}

type configResponse struct {
	Hash     string         `json:"hash"`
	Snapshot *core.Snapshot `json:"snapshot"`
}

type peerStat struct {
	PublicKey string `json:"public_key"`
	Endpoint  string `json:"endpoint,omitempty"`
	Handshake int64  `json:"handshake,omitempty"`
	Rx        int64  `json:"rx"`
	Tx        int64  `json:"tx"`
	// Added is when the worker added the peer; 0: that is not known.
	Added int64 `json:"added,omitempty"`
}

// removedStat is what a peer had moved when the worker removed it.
type removedStat struct {
	peerStat
	N int64 `json:"n"` // they are counted
}

// statusRequest is what a worker reports. This server reads it with
// readStatus, which knows its fields.
type statusRequest struct {
	Version        string     `json:"version"`
	Implementation string     `json:"implementation"`
	Applied        string     `json:"applied"`
	Error          string     `json:"error,omitempty"`
	LimitsError    string     `json:"limits_error,omitempty"`
	Peers          []peerStat `json:"peers"`
	// Time is when Peers was read, by the worker's clock, as its handshakes
	// are; 0 from versions before 0.11.1.
	Time int64 `json:"time,omitempty"`
	// Removed are the peers removed since the last report that this server
	// answered. Run is another one with each start of the worker, which
	// counts them from 1 then.
	Removed []removedStat `json:"removed,omitempty"`
	Run     string        `json:"run,omitempty"`
	// Seq counts the reports of a run, from 1; 0 from versions before 0.14.4.
	Seq int64 `json:"seq,omitempty"`
}

// clockSlack is how many seconds a worker's clock can differ from this
// server's without its handshakes being converted: a report takes time too,
// and they would change with each.
const clockSlack = 5

type errorResponse struct {
	Error string `json:"error"`
}

// Request limits.
const (
	maxJoinBody   = 4 << 10
	maxStatusBody = 16 << 20
	// maxStatusValue bounds one value of a report, which is read into
	// memory at once: a client's statistics, or an error message.
	maxStatusValue = 1 << 20
	// longPoll is how long a config request waits for a change.
	longPoll = 50 * time.Second
	// maxRequests bounds a worker's concurrent requests.
	maxRequests = 4
	// requestsPerMinute bounds a worker's config and status requests, each
	// on its own: it long-polls for config about once a minute and reports
	// every ten seconds, and more often after changes.
	requestsPerMinute = 60
	// joinsPerMinute bounds join attempts per address (IPv6: per /64), and
	// those with the secret of a pending join token per token instead, so
	// that a host sharing a new worker's address cannot keep it from
	// joining.
	joinsPerMinute = 10
	// addressRequestsPerMinute bounds the config and status requests of
	// an address, before its key is looked up; several workers may share
	// one address. The requests with the key of a known worker have the
	// same limit per key instead.
	addressRequestsPerMinute = 1200
	// Connection limits (see limitListener): connections whose key is not
	// known yet, in all, and connections of a known worker, per location.
	maxUnverified       = 1024
	maxConnsPerLocation = 8
)

// Server is the main server's API for its workers.
type Server struct {
	Svc *core.Service
	Log *slog.Logger
	// LongPoll overrides longPoll (tests).
	LongPoll time.Duration

	joins     *auth.RateLimiter
	tokens    *auth.RateLimiter // joins per pending join token
	requests  *auth.RateLimiter
	addresses *auth.RateLimiter
	pinned    *auth.RateLimiter // requests per known key
	busyMu    sync.Mutex
	busy      map[string]int
	// pins are the key pins of the workers known at pinsAt, and pending
	// the hashes of the join tokens not used yet, with their expiry. Their
	// requests skip the address limit, which protects only the lookup of
	// unknown keys and tokens: a host that shares a worker's address
	// cannot keep it out. A TLS client proves it holds the key of its pin.
	// After a failed reading the last good one is kept.
	pinsMu     sync.Mutex
	pins       map[string]bool
	pending    map[string]int64
	pinsAt     time.Time
	pinsFailed bool // the last reading failed, at pinsAt
	// conns are the connection limits of limitListener: unverified in all,
	// and verified per location.
	conns [2]int
	// limit is the limitListener of Serve (tests).
	limit atomic.Pointer[limitListener]
	// wrap, when set, wraps the listener of Serve under its limitListener
	// (tests).
	wrap func(net.Listener) net.Listener
}

// NewServer returns the API of a main server.
func NewServer(svc *core.Service, log *slog.Logger) *Server {
	return &Server{
		Svc: svc, Log: log, LongPoll: longPoll,
		joins:     auth.NewRateLimiter(joinsPerMinute),
		tokens:    auth.NewRateLimiter(joinsPerMinute),
		requests:  auth.NewRateLimiter(requestsPerMinute),
		addresses: auth.NewRateLimiter(addressRequestsPerMinute),
		pinned:    auth.NewRateLimiter(addressRequestsPerMinute),
		busy:      map[string]int{},
		conns:     [2]int{maxUnverified, maxConnsPerLocation},
	}
}

// TLSConfig returns the TLS configuration of the API: TLS 1.3 only, with a
// client certificate, which the handlers check against the pins. Sessions
// are never resumed, so every connection presents its certificate afresh.
func TLSConfig(id *Identity) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{id.TLSCertificate()},
		ClientAuth:             tls.RequireAnyClientCert,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) != 1 || len(raw[0]) > maxCert {
				return errors.New("cluster: a worker sends one certificate")
			}
			return nil
		},
	}
}

// Handler returns the API's handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+pathJoin, s.handleJoin)
	mux.HandleFunc("GET "+pathConfig, s.worker(pathConfig, s.handleConfig))
	mux.HandleFunc("POST "+pathStatus, s.worker(pathStatus, s.handleStatus))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		cw := &closeUnverified{ResponseWriter: w, r: r}
		mux.ServeHTTP(cw, r)
		cw.check() // nothing was written
	})
}

// Serve runs the API on addr until ctx is done.
func (s *Server) Serve(ctx context.Context, addr string, id *Identity) error {
	// HTTP/1.1 only, as workers speak it: a closed connection then ends
	// every request on it.
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		TLSConfig:         TLSConfig(id),
		Protocols:         &protocols,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      s.LongPoll + 30*time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ConnContext:       withConn,
		// "OPTIONS *" goes to the handler too, which closes an unverified
		// connection after it.
		DisableGeneralOptionsHandler: true,
		// Handshake failures of scanners are noise.
		ErrorLog: slog.NewLogLogger(s.Log.Handler(), slog.LevelDebug),
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if s.wrap != nil {
		ln = s.wrap(ln)
	}
	limit := newLimitListener(ln, s.conns[0], s.conns[1])
	s.limit.Store(limit)
	ln = limit
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ServeTLS(ln, "", "") }()
	s.Log.Info("listening for workers", "addr", addr)
	select {
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
		return nil
	case err := <-errCh:
		return err
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ipKey is the key that limits an address: IPv6 addresses per /64, since
// one host commonly holds a whole /64, and an IPv4-mapped address as the
// IPv4 address it is.
func ipKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	if a = a.Unmap(); a.Is4() {
		return a.String()
	}
	p, _ := a.WithZone("").Prefix(64)
	return p.String()
}

func peerPin(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	return PinOf(r.TLS.PeerCertificates[0])
}

func decodeBody(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	body := http.MaxBytesReader(w, r.Body, limit)
	if err := json.NewDecoder(body).Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{"invalid request"})
		return false
	}
	if _, err := io.Copy(io.Discard, body); err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{"invalid request"})
		return false
	}
	return true
}

// closeConn ends the connection after the response: it has no known
// worker's key, so it may not stay open.
func closeConn(w http.ResponseWriter) {
	w.Header().Set("Connection", "close")
}

func (s *Server) handleJoin(w http.ResponseWriter, r *http.Request) {
	// A worker joins with a new key, which is not known on this
	// connection yet.
	closeConn(w)
	ip := clientIP(r)
	var req joinRequest
	if !decodeBody(w, r, maxJoinBody, &req) {
		return
	}
	// A pending token is limited on its own, not with its address.
	var allowed bool
	if hash := core.JoinSecretHash(req.Secret); s.pendingJoin(r.Context(), hash) {
		allowed = s.tokens.Allow(hash)
	} else {
		allowed = s.joins.Allow(ipKey(ip))
	}
	if !allowed {
		writeJSON(w, http.StatusTooManyRequests, errorResponse{"too many attempts; try again in a minute"})
		return
	}
	pin := peerPin(r)
	l, err := s.Svc.JoinLocation(r.Context(), core.JoinRequest{
		Secret: req.Secret, Pin: pin, PublicKey: req.PublicKey, Implementation: req.Implementation, Version: req.Version,
	}, ip)
	var ve *core.ValidationError
	switch {
	case errors.Is(err, core.ErrJoin):
		s.Log.Warn("a worker tried to join with an invalid, used or expired token", "ip", ip)
		writeJSON(w, http.StatusForbidden, errorResponse{"the join token is invalid, used or expired; create a new one on the main server"})
		return
	case errors.As(err, &ve):
		writeJSON(w, http.StatusBadRequest, errorResponse{ve.Error()})
		return
	case err != nil:
		s.Log.Error("joining a worker failed", "err", err)
		writeJSON(w, http.StatusInternalServerError, errorResponse{"internal error"})
		return
	}
	s.forgetPins()
	s.Log.Info("a worker joined", "location", l.Name, "ip", ip)
	writeJSON(w, http.StatusOK, joinResponse{Location: l.ID, Name: l.Name})
}

// errNotPart tells a worker that it was removed or replaced: it stops
// serving its clients.
var errNotPart = errorResponse{"this worker is not part of the setup: it was removed or replaced"}

// pinsRefresh is how long the known workers' pins are kept before they are
// read again, and pinsRetry how long after a failed reading.
const (
	pinsRefresh = 30 * time.Second
	pinsRetry   = 5 * time.Second
)

// knownPin reports whether pin was a known worker's at the last reading
// of the pins, at most pinsRefresh ago. It only decides whether a request
// skips the address limit; the lookup that follows decides whether it is
// served.
func (s *Server) knownPin(ctx context.Context, pin string) bool {
	if pin == "" {
		return false
	}
	s.pinsMu.Lock()
	defer s.pinsMu.Unlock()
	s.readPins(ctx)
	return s.pins[pin]
}

// pendingJoin reports whether hash was a join token's not used yet at the
// last reading, and has not expired. Like knownPin, it only decides which
// limit a join attempt counts against.
func (s *Server) pendingJoin(ctx context.Context, hash string) bool {
	s.pinsMu.Lock()
	defer s.pinsMu.Unlock()
	s.readPins(ctx)
	exp, ok := s.pending[hash]
	return ok && exp > time.Now().Unix()
}

// readPins reads the pins and pending join tokens again when the last
// reading is older than pinsRefresh, or pinsRetry after a failed one, so
// that requests do not queue for the database while it fails (pinsMu
// held).
func (s *Server) readPins(ctx context.Context) {
	wait := pinsRefresh
	if s.pinsFailed {
		wait = pinsRetry
	}
	if !s.pinsAt.IsZero() && time.Since(s.pinsAt) < wait {
		return
	}
	// Not bound to the request: a request that ends early must not make
	// the reading fail for all.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	ls, err := s.Svc.Store.ListLocations(rctx)
	cancel()
	s.pinsFailed = err != nil
	s.pinsAt = time.Now()
	if err != nil {
		s.Log.Warn("reading the workers' keys failed", "err", err)
		return
	}
	s.pins = make(map[string]bool, len(ls))
	s.pending = map[string]int64{}
	for _, l := range ls {
		if l.TLSPin != "" {
			s.pins[l.TLSPin] = true
		}
		if l.JoinHash != "" {
			s.pending[l.JoinHash] = l.JoinExpires
		}
	}
}

// dropPin stops counting pin as known until the pins are read again: its
// worker was removed or replaced.
func (s *Server) dropPin(pin string) {
	s.pinsMu.Lock()
	delete(s.pins, pin)
	s.pinsMu.Unlock()
}

// forgetPins makes the next request read the pins again: a worker joined.
// The last reading counts until one succeeds.
func (s *Server) forgetPins() {
	s.pinsMu.Lock()
	s.pinsAt, s.pinsFailed = time.Time{}, false
	s.pinsMu.Unlock()
}

// worker authenticates a request by its certificate's pin. An unknown pin
// is told so with 401, and its connection is closed; a known one's
// connection counts for its location from then on. Requests with a pin
// that is not a known worker's are rate limited per address before the
// lookup, and a worker's requests on each path after it.
func (s *Server) worker(path string, h func(http.ResponseWriter, *http.Request, *store.Location)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pin := peerPin(r)
		// Every refusal for too many requests closes the connection, so
		// a sender has to connect again to send more.
		tooMany := func() {
			closeConn(w)
			writeJSON(w, http.StatusTooManyRequests, errorResponse{"too many requests"})
		}
		if known := s.knownPin(r.Context(), pin); known && !s.pinned.Allow(pin) || !known && !s.addresses.Allow(ipKey(clientIP(r))) {
			tooMany()
			return
		}
		l, err := s.Svc.WorkerByPin(r.Context(), pin)
		if errors.Is(err, store.ErrNotFound) {
			s.dropPin(pin)
			closeConn(w)
			writeJSON(w, http.StatusUnauthorized, errNotPart)
			return
		}
		if err != nil {
			s.Log.Error("looking up a worker failed", "err", err)
			writeJSON(w, http.StatusInternalServerError, errorResponse{"internal error"})
			return
		}
		verifyConn(r, l.ID)
		if !s.requests.Allow(path + " " + l.ID) {
			tooMany()
			return
		}
		s.busyMu.Lock()
		if s.busy[l.ID] >= maxRequests {
			s.busyMu.Unlock()
			tooMany()
			return
		}
		s.busy[l.ID]++
		s.busyMu.Unlock()
		defer func() {
			s.busyMu.Lock()
			if s.busy[l.ID]--; s.busy[l.ID] <= 0 {
				delete(s.busy, l.ID)
			}
			s.busyMu.Unlock()
		}()
		h(w, r, l)
	}
}

// handleConfig returns the worker's snapshot once it differs from the one
// the worker has, waiting for a change for up to LongPoll; 204 means no
// change.
func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request, l *store.Location) {
	ctx := r.Context()
	have := r.URL.Query().Get("have")
	timeout := time.NewTimer(s.LongPoll)
	defer timeout.Stop()
	for {
		changed := s.Svc.Changes()
		snap, err := s.Svc.LocationSnapshot(ctx, l)
		if err != nil {
			s.Log.Error("building a worker's snapshot failed", "location", l.ID, "err", err)
			writeJSON(w, http.StatusInternalServerError, errorResponse{"internal error"})
			return
		}
		s.Svc.NoteGiven(l.ID, snap)
		var cut []string
		if !r.URL.Query().Has(paramLists) {
			snap, cut = snap.Flat()
		}
		if !r.URL.Query().Has(paramLimits) {
			snap = snap.WithoutLimits()
		}
		h := snap.Hash()
		s.Svc.NoteHash(l.ID, h)
		if h != have {
			if len(cut) > 0 {
				s.Log.Warn("an earlier version runs on a worker and does not take all firewall rules of some clients: they reach less than they may there; update the worker", "location", l.ID, "clients", len(cut), "such_as", cut[:min(len(cut), 5)])
			}
			writeJSON(w, http.StatusOK, configResponse{Hash: h, Snapshot: snap})
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-timeout.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-changed:
			// The location may have changed or gone. Only a location that
			// is gone or has another worker refuses this one: on any other
			// error the worker keeps its clients and asks again.
			cur, err := s.Svc.Store.GetLocation(ctx, l.ID)
			if errors.Is(err, store.ErrNotFound) || (err == nil && peerPin(r) != cur.TLSPin) {
				closeConn(w)
				writeJSON(w, http.StatusUnauthorized, errNotPart)
				return
			}
			if err != nil {
				s.Log.Error("looking up a worker failed", "location", l.ID, "err", err)
				writeJSON(w, http.StatusInternalServerError, errorResponse{"internal error"})
				return
			}
			l = cur
		}
	}
}

// report returns what req says, read at the time now.
func (req *statusRequest) report(now time.Time) core.Report {
	rep := core.Report{Version: req.Version, Implementation: req.Implementation, Applied: req.Applied, Error: req.Error, LimitsError: req.LimitsError}
	// By this server's clock, which other times are compared by. What was
	// cannot be in the future; an earlier version whose clock is ahead
	// reports it as now.
	at := func(t int64) time.Time {
		if t <= 0 {
			return time.Time{}
		}
		if d := now.Unix() - req.Time; req.Time > 0 && (d < -clockSlack || d > clockSlack) {
			t = now.Unix() - max(req.Time-t, 0)
		}
		return time.Unix(max(min(t, now.Unix()), 1), 0)
	}
	stat := func(p peerStat) wg.PeerStat {
		st := wg.PeerStat{PublicKey: p.PublicKey, RxBytes: p.Rx, TxBytes: p.Tx, LatestHandshake: at(p.Handshake), Added: at(p.Added), AddedThere: max(p.Added, 0)}
		// A client's address as the worker sees it: no zone, which only
		// a link-local address on the worker's own network would have.
		if ap, err := netip.ParseAddrPort(p.Endpoint); err == nil && ap.Addr().Zone() == "" && ap.Port() != 0 {
			st.Endpoint = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
		}
		return st
	}
	for _, p := range req.Peers {
		rep.Peers = append(rep.Peers, stat(p))
	}
	rep.Run, rep.Seq = req.Run, req.Seq
	for _, p := range req.Removed {
		rep.Removed = append(rep.Removed, core.RemovedPeer{PeerStat: stat(p.peerStat), N: p.N})
	}
	return rep
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request, l *store.Location) {
	body := http.MaxBytesReader(w, r.Body, maxStatusBody)
	req, err := readStatus(body, core.MaxReportPeers)
	if err == nil {
		_, err = io.Copy(io.Discard, body)
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorResponse{"invalid request"})
		return
	}
	// A worker replaced or removed while its report was read is not the
	// location's worker any more: its report is not recorded.
	err = s.Svc.LocationReport(r.Context(), l, req.report(time.Now()))
	if errors.Is(err, core.ErrWorkerReplaced) {
		closeConn(w)
		writeJSON(w, http.StatusUnauthorized, errNotPart)
		return
	}
	if errors.Is(err, core.ErrReportLate) {
		writeJSON(w, http.StatusConflict, errorResponse{"there was a later report"})
		return
	}
	if err != nil {
		s.Log.Error("recording a worker's report failed", "location", l.ID, "err", err)
		writeJSON(w, http.StatusInternalServerError, errorResponse{"internal error"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
