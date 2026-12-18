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
}

type statusRequest struct {
	Version        string     `json:"version"`
	Implementation string     `json:"implementation"`
	Applied        string     `json:"applied"`
	Error          string     `json:"error,omitempty"`
	Peers          []peerStat `json:"peers"`
}

type errorResponse struct {
	Error string `json:"error"`
}

// Request limits.
const (
	maxJoinBody   = 4 << 10
	maxStatusBody = 16 << 20
	// longPoll is how long a config request waits for a change.
	longPoll = 50 * time.Second
	// maxRequests bounds a worker's concurrent requests.
	maxRequests = 4
)

// Server is the main server's API for its workers.
type Server struct {
	Svc *core.Service
	Log *slog.Logger
	// LongPoll overrides longPoll (tests).
	LongPoll time.Duration

	joins  *auth.RateLimiter
	busyMu sync.Mutex
	busy   map[string]int
}

// NewServer returns the API of a main server.
func NewServer(svc *core.Service, log *slog.Logger) *Server {
	return &Server{Svc: svc, Log: log, LongPoll: longPoll, joins: auth.NewRateLimiter(10), busy: map[string]int{}}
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
	mux.HandleFunc("GET "+pathConfig, s.worker(s.handleConfig))
	mux.HandleFunc("POST "+pathStatus, s.worker(s.handleStatus))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

// Serve runs the API on addr until ctx is done.
func (s *Server) Serve(ctx context.Context, addr string, id *Identity) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.Handler(),
		TLSConfig:         TLSConfig(id),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      s.LongPoll + 30*time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		// Handshake failures of scanners are noise.
		ErrorLog: slog.NewLogLogger(s.Log.Handler(), slog.LevelDebug),
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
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

func (s *Server) handleJoin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.joins.Allow(ip) {
		writeJSON(w, http.StatusTooManyRequests, errorResponse{"too many attempts; try again in a minute"})
		return
	}
	var req joinRequest
	if !decodeBody(w, r, maxJoinBody, &req) {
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
	s.Log.Info("a worker joined", "location", l.Name, "ip", ip)
	writeJSON(w, http.StatusOK, joinResponse{Location: l.ID, Name: l.Name})
}

// worker authenticates a request by its certificate's pin. An unknown pin
// is told so with 401: the worker was removed or replaced, and stops
// serving its clients.
func (s *Server) worker(h func(http.ResponseWriter, *http.Request, *store.Location)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		l, err := s.Svc.WorkerByPin(r.Context(), peerPin(r))
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusUnauthorized, errorResponse{"this worker is not part of the setup: it was removed or replaced"})
			return
		}
		if err != nil {
			s.Log.Error("looking up a worker failed", "err", err)
			writeJSON(w, http.StatusInternalServerError, errorResponse{"internal error"})
			return
		}
		s.busyMu.Lock()
		if s.busy[l.ID] >= maxRequests {
			s.busyMu.Unlock()
			writeJSON(w, http.StatusTooManyRequests, errorResponse{"too many requests"})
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
		if h := snap.Hash(); h != have {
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
			// The location may have changed or gone.
			if l, err = s.Svc.Store.GetLocation(ctx, l.ID); err != nil || peerPin(r) != l.TLSPin {
				writeJSON(w, http.StatusUnauthorized, errorResponse{"this worker is not part of the setup: it was removed or replaced"})
				return
			}
		}
	}
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request, l *store.Location) {
	var req statusRequest
	if !decodeBody(w, r, maxStatusBody, &req) {
		return
	}
	rep := core.Report{Version: req.Version, Implementation: req.Implementation, Applied: req.Applied, Error: req.Error}
	for _, p := range req.Peers {
		if !wg.ValidKey(p.PublicKey) || p.Rx < 0 || p.Tx < 0 {
			continue
		}
		st := wg.PeerStat{PublicKey: p.PublicKey, RxBytes: p.Rx, TxBytes: p.Tx}
		if ap, err := netip.ParseAddrPort(p.Endpoint); err == nil {
			st.Endpoint = ap.String()
		}
		if p.Handshake > 0 {
			st.LatestHandshake = time.Unix(p.Handshake, 0)
		}
		rep.Peers = append(rep.Peers, st)
	}
	s.Svc.LocationReport(r.Context(), l, rep)
	w.WriteHeader(http.StatusNoContent)
}
