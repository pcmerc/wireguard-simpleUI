// Package auditfwd sends a copy of every audit log entry to another place as
// it is written: the service's own output, or a log server that speaks
// syslog (RFC 5424, with the entry as JSON). Whoever takes over this server
// can change its database, but not what a log server already received.
//
// The database stays the record. Sending never delays or fails the action
// that is recorded: entries wait in a queue, and when the log server cannot
// be reached for so long that the queue is full, the oldest ones are left
// out, and an entry that says how many is sent in their place.
package auditfwd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

const (
	queueSize    = 4096
	dialTimeout  = 10 * time.Second
	writeTimeout = 10 * time.Second
	minBackoff   = time.Second
	maxBackoff   = time.Minute

	// priority is the syslog facility authpriv (10) with severity info (6).
	priority = 10*8 + 6
	appName  = "wireguard-simpleui"
)

// Forwarder sends entries to one target.
type Forwarder struct {
	target config.AuditTarget
	tls    *tls.Config
	out    io.Writer // for stdout
	host   string    // this server's name in the messages
	log    *slog.Logger

	queue chan []byte // JSON of the entries
	done  chan struct{}
	stop  context.CancelFunc

	mu      sync.Mutex
	closed  bool
	dropped int   // entries left out since the last one that was sent
	err     error // of the last attempt, nil when it succeeded
	errAt   time.Time
}

// New returns a running Forwarder to t; Close ends it. caFile, when set, is a
// PEM bundle that replaces the system's certificate authorities for tls.
func New(t config.AuditTarget, caFile string, log *slog.Logger) (*Forwarder, error) {
	f := &Forwarder{target: t, out: os.Stdout, host: hostname(), log: log, queue: make(chan []byte, queueSize), done: make(chan struct{})}
	if t.Scheme == "tls" {
		f.tls = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: t.Host}
		if caFile != "" {
			pem, err := os.ReadFile(caFile)
			if err != nil {
				return nil, err
			}
			f.tls.RootCAs = x509.NewCertPool()
			if !f.tls.RootCAs.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("%s holds no certificate", caFile)
			}
		}
	}
	ctx, stop := context.WithCancel(context.Background())
	f.stop = stop
	go f.run(ctx)
	return f, nil
}

// hostname returns this host's name as RFC 5424 allows it.
func hostname() string {
	h, _ := os.Hostname()
	h = strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' {
			return -1
		}
		return r
	}, h)
	if h == "" {
		return "-"
	}
	return h[:min(len(h), 255)]
}

// Entry is an audit entry as it is sent and exported.
type Entry struct {
	ID      string `json:"id,omitempty"`
	Time    string `json:"time"`
	Actor   string `json:"actor"`
	ActorID string `json:"actor_id,omitempty"`
	Action  string `json:"action"`
	Target  string `json:"target"`
	Details string `json:"details"`
	IP      string `json:"ip"`
}

// EntryOf returns e as it is sent and exported.
func EntryOf(e *store.AuditEntry) Entry {
	return Entry{ID: e.ID, Time: e.Time().UTC().Format(time.RFC3339Nano), Actor: e.Actor, ActorID: e.ActorID,
		Action: e.Action, Target: e.Target, Details: e.Details, IP: e.IP}
}

// Send queues e. It never blocks.
func (f *Forwarder) Send(e *store.AuditEntry) {
	b, err := json.Marshal(EntryOf(e)) // escapes line breaks and control characters
	if err != nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return
	}
	for {
		select {
		case f.queue <- b:
			return
		default:
		}
		select {
		case <-f.queue: // the oldest makes room
			f.dropped++
		default:
		}
	}
}

// Status is the state of the forwarding for administrators.
type Status struct {
	Target string
	// Err is why the last attempt failed, "" when it succeeded, and Since
	// when attempts began to fail.
	Err   string
	Since time.Time
}

// Status returns the state of the forwarding.
func (f *Forwarder) Status() Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := Status{Target: f.target.String()}
	if f.err != nil {
		s.Err, s.Since = f.err.Error(), f.errAt
	}
	return s
}

// Close sends what is still queued, until ctx ends, and stops.
func (f *Forwarder) Close(ctx context.Context) {
	f.mu.Lock()
	if !f.closed {
		f.closed = true
		close(f.queue)
	}
	f.mu.Unlock()
	select {
	case <-f.done:
	case <-ctx.Done():
		f.stop()
		<-f.done
	}
	f.stop()
}

func (f *Forwarder) run(ctx context.Context) {
	defer close(f.done)
	c := &conn{f: f}
	defer c.close()
	for b := range f.queue {
		if n := f.takeDropped(); n > 0 {
			f.log.Error("audit entries were not forwarded: the queue was full", "target", f.target.String(), "entries", n)
			gap, _ := json.Marshal(Entry{Time: time.Now().UTC().Format(time.RFC3339Nano), Actor: "system", Action: "audit.forward_dropped",
				Details: fmt.Sprintf("%d entries were not forwarded while this log server could not be reached; the audit log has them", n)})
			if !f.deliver(ctx, c, gap) {
				return
			}
		}
		if !f.deliver(ctx, c, b) {
			return
		}
	}
}

func (f *Forwarder) takeDropped() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.dropped
	f.dropped = 0
	return n
}

// deliver sends one entry, trying again until it succeeds; it reports false
// when ctx ended first.
func (f *Forwarder) deliver(ctx context.Context, c *conn, b []byte) bool {
	for wait := minBackoff; ; wait = min(2*wait, maxBackoff) {
		err := c.write(ctx, b)
		if ctx.Err() != nil && err != nil {
			return false
		}
		f.result(err)
		if err == nil {
			return true
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return false
		case <-t.C:
		}
	}
}

// result records the outcome of an attempt, and logs when it changes.
func (f *Forwarder) result(err error) {
	f.mu.Lock()
	was := f.err
	f.err = err
	if err != nil && was == nil {
		f.errAt = time.Now()
	}
	f.mu.Unlock()
	switch {
	case err != nil && was == nil:
		f.log.Error("forwarding the audit log fails; trying again", "target", f.target.String(), "err", err)
	case err == nil && was != nil:
		f.log.Info("the audit log is forwarded again", "target", f.target.String())
	}
}

// message returns b as a syslog message (RFC 5424).
func (f *Forwarder) message(b []byte, at time.Time) []byte {
	return append(fmt.Appendf(nil, "<%d>1 %s %s %s %d audit - ", priority, at.UTC().Format("2006-01-02T15:04:05.000000Z"), f.host, appName, os.Getpid()), b...)
}

// conn is the connection to a log server, opened when needed.
type conn struct {
	f    *Forwarder
	c    net.Conn
	gone chan struct{} // closed when the server closed the connection
}

func (c *conn) close() {
	if c.c != nil {
		c.c.Close()
		c.c = nil
	}
}

func (c *conn) write(ctx context.Context, b []byte) error {
	f := c.f
	if f.target.Scheme == "stdout" {
		_, err := f.out.Write(append([]byte(`{"audit":`), append(b, '}', '\n')...))
		return err
	}
	if c.c != nil {
		select {
		case <-c.gone:
			c.close()
		default:
		}
	}
	if c.c == nil {
		if err := c.dial(ctx); err != nil {
			return err
		}
	}
	msg := f.message(b, time.Now())
	if f.target.Scheme != "udp" {
		// Octet counting (RFC 6587, RFC 5425).
		msg = append(fmt.Appendf(nil, "%d ", len(msg)), msg...)
	}
	nc := c.c
	_ = nc.SetWriteDeadline(time.Now().Add(writeTimeout))
	// A context that ends also ends the write.
	stop := context.AfterFunc(ctx, func() { _ = nc.SetWriteDeadline(time.Now()) })
	defer stop()
	if _, err := nc.Write(msg); err != nil {
		c.close()
		return err
	}
	return nil
}

func (c *conn) dial(ctx context.Context) error {
	t := c.f.target
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	network, addr := "tcp", net.JoinHostPort(t.Host, t.Port)
	if t.Scheme == "udp" {
		network = "udp"
	}
	d := &net.Dialer{KeepAlive: 30 * time.Second}
	var nc net.Conn
	var err error
	if t.Scheme == "tls" {
		nc, err = (&tls.Dialer{NetDialer: d, Config: c.f.tls}).DialContext(ctx, network, addr)
	} else {
		nc, err = d.DialContext(ctx, network, addr)
	}
	if err != nil {
		return err
	}
	c.c, c.gone = nc, make(chan struct{})
	if t.Scheme != "udp" {
		// A log server sends nothing back; a read ends when it closes the
		// connection, which the next write would not notice.
		go func(nc net.Conn, gone chan struct{}) {
			_, _ = io.Copy(io.Discard, nc)
			close(gone)
		}(nc, c.gone)
	}
	return nil
}
