// Package auditfwd sends a copy of every audit log entry to another place as
// it is written: the service's own output, or a log server that speaks
// syslog (RFC 5424, with the entry as JSON). Whoever takes over this server
// can change its database, but not what a log server already received.
//
// The database stays the record. Sending never delays or fails the action
// that is recorded: entries wait in a queue, and when the log server cannot
// be reached for so long that the queue is full, the oldest ones are left
// out, and an entry that says how many is sent in their place.
//
// Syslog has no acknowledgements. All there is to see is a connection that
// ends: a proxy in front of a stopped log server accepts connections and
// then closes them, and with TLS 1.3 a server may refuse this one only after
// its first message. So an entry written over tcp or tls counts as received
// once its connection stood for confirmAfter. What was written shortly
// before one ended is sent again, and may arrive twice, with the same ID.
package auditfwd

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

const (
	queueSize    = 4096
	dialTimeout  = 10 * time.Second
	writeTimeout = 10 * time.Second
	minBackoff   = time.Second
	maxBackoff   = time.Minute

	confirmAfter = 15 * time.Second
	// settle is how long a new connection is watched before its first use,
	// for one that is accepted only to be closed.
	settle = 300 * time.Millisecond
	// unackedTimeout ends a connection whose other side is gone without a
	// word. It must be well below confirmAfter.
	unackedTimeout = 10 * time.Second
	// goodbye bounds waiting for the server to close the connection at the
	// end, which it does once it has read everything.
	goodbye = time.Second
	// stopWait bounds waiting for a write that nothing can end, such as one
	// to an output that nobody reads.
	stopWait = 2 * time.Second

	// priority is the syslog facility authpriv (10) with severity info (6).
	priority = 10*8 + 6
	appName  = "wireguard-simpleui"
)

// ready is a channel that is always ready.
var ready = func() <-chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}()

// Forwarder sends entries to one target.
type Forwarder struct {
	target config.AuditTarget
	tls    *tls.Config
	out    io.Writer // for stdout
	host   string    // this server's name in the messages
	log    *slog.Logger

	confirm, settle time.Duration // confirmAfter and settle, but for tests

	queue chan []byte // JSON of the entries
	done  chan struct{}
	stop  context.CancelFunc

	mu      sync.Mutex
	closed  bool
	dropped int   // entries left out since the last one that was sent
	err     error // of the last attempt, nil when it succeeded
	errAt   time.Time
	known   bool // there was an attempt
}

// New returns a running Forwarder to t; Close ends it. caFile, when set, is a
// PEM bundle that replaces the system's certificate authorities for tls.
func New(t config.AuditTarget, caFile string, log *slog.Logger) (*Forwarder, error) {
	f, err := prepare(t, caFile, log)
	if err != nil {
		return nil, err
	}
	f.start()
	return f, nil
}

func prepare(t config.AuditTarget, caFile string, log *slog.Logger) (*Forwarder, error) {
	f := &Forwarder{target: t, out: os.Stdout, host: hostname(), log: log, confirm: confirmAfter, settle: settle,
		queue: make(chan []byte, queueSize), done: make(chan struct{})}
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
	return f, nil
}

func (f *Forwarder) start() {
	ctx, stop := context.WithCancel(context.Background())
	f.stop = stop
	go f.run(ctx)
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

// plain escapes what json.Marshal leaves in b and a terminal would act on:
// control characters from U+007F on, and those that are not visible or change
// the direction of the text.
func plain(b []byte) []byte {
	if !bytes.ContainsFunc(b, hidden) {
		return b
	}
	var out []byte
	for _, r := range string(b) {
		switch {
		case !hidden(r):
			out = utf8.AppendRune(out, r)
		case r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			out = fmt.Appendf(out, `\u%04x\u%04x`, hi, lo)
		default:
			out = fmt.Appendf(out, `\u%04x`, r)
		}
	}
	return out
}

func hidden(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf) }

// Send queues e. It never blocks.
func (f *Forwarder) Send(e *store.AuditEntry) {
	b, err := json.Marshal(EntryOf(e))
	if err != nil {
		return
	}
	b = plain(b)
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
	// Known is false until there was something to send since the start.
	Known bool
}

// Status returns the state of the forwarding.
func (f *Forwarder) Status() Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := Status{Target: f.target.String(), Known: f.known}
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
	defer f.stop()
	select {
	case <-f.done:
		return
	case <-ctx.Done():
	}
	f.stop()
	t := time.NewTimer(stopWait)
	defer t.Stop()
	select {
	case <-f.done:
	case <-t.C:
	}
}

func (f *Forwarder) run(ctx context.Context) {
	defer close(f.done)
	c := &conn{f: f, wait: minBackoff}
	defer c.close()
	left := func(n int) {
		if n += count(c.again) + len(f.queue) + f.takeDropped(); n > 0 {
			f.log.Error("audit entries were not forwarded before the stop; the audit log has them", "target", f.target.String(), "entries", n)
		}
	}
	for open := true; open; {
		var b []byte
		var tell <-chan struct{}
		if f.incomplete() {
			tell = ready
		}
		select {
		case b, open = <-f.queue:
		case <-tell: // that entries were left out
		case <-c.ended():
		case <-c.stands:
			// What failed before works again.
			c.stands, c.wait = nil, minBackoff
			f.result(nil)
			continue
		}
		waiting := 0
		if b != nil {
			waiting = 1
		}
		if n := f.takeDropped(); n > 0 {
			f.log.Error("audit entries were not forwarded: the queue was full", "target", f.target.String(), "entries", n)
			gap, _ := json.Marshal(Entry{Time: time.Now().UTC().Format(time.RFC3339Nano), Actor: "system", Action: "audit.forward_dropped",
				Details: fmt.Sprintf("%d entries were not forwarded while this log server could not be reached; the audit log has them", n)})
			if !f.deliver(ctx, c, &message{gap, n}) {
				left(n + waiting)
				return
			}
		}
		var m *message
		if b != nil {
			m = &message{b, 1}
		}
		if !f.deliver(ctx, c, m) {
			left(waiting)
			return
		}
	}
	for !c.finish(ctx) {
		if !f.deliver(ctx, c, nil) {
			break
		}
	}
	left(0)
	if c.unsure > 0 {
		f.log.Warn("the log server did not close the connection in time after the last audit entries: it may still read them, or not have them; the audit log has them", "target", f.target.String(), "entries", c.unsure)
	}
}

// incomplete reports whether entries were left out and that was not told.
func (f *Forwarder) incomplete() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dropped > 0
}

func (f *Forwarder) takeDropped() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.dropped
	f.dropped = 0
	return n
}

// deliver sends one entry (none when nil) after those to send again, trying
// again until it succeeds; it reports false when ctx ended first.
func (f *Forwarder) deliver(ctx context.Context, c *conn, m *message) bool {
	for {
		err := c.write(ctx, m)
		if err == nil {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		f.result(err)
		t := time.NewTimer(c.wait)
		c.wait = min(2*c.wait, maxBackoff)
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
	f.err, f.known = err, true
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

// works reports whether the last attempt is known to have succeeded.
func (f *Forwarder) works() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.known && f.err == nil
}

// syslog returns b as a syslog message (RFC 5424).
func (f *Forwarder) syslog(b []byte, at time.Time) []byte {
	return append(fmt.Appendf(nil, "<%d>1 %s %s %s %d audit - ", priority, at.UTC().Format("2006-01-02T15:04:05.000000Z"), f.host, appName, os.Getpid()), b...)
}

// conn is the connection to a log server, opened when needed. Only run's
// goroutine uses it.
type conn struct {
	f    *Forwarder
	l    *link     // nil when there is none
	sent []written // over l, not received for certain yet, oldest first
	// over are those that sent has no room for, oldest first.
	over []uncertain
	// again are the entries to send again, before any other.
	again []message
	wait  time.Duration // before the next attempt, when one fails
	// stands fires when l has stood for long enough to say that forwarding
	// works; nil when that is known.
	stands <-chan time.Time
	// unsure is how many entries nobody will know of whether they arrived,
	// after the end.
	unsure int
}

// message is an entry to send. One that says that n others were left out
// counts as those: whoever loses it knows of none of them.
type message struct {
	b []byte
	n int
}

// count returns how many entries ms are or stand for.
func count(ms []message) int {
	n := 0
	for _, m := range ms {
		n += m.n
	}
	return n
}

type written struct {
	message
	at time.Time
}

// uncertain counts entries written between from and to.
type uncertain struct {
	n        int
	from, to time.Time
}

// link is one connection.
type link struct {
	net.Conn
	gone chan struct{} // closed when the server ended the connection
	at   time.Time     // when that was, and why, nil for a regular end
	err  error
}

// endedError says that the server ended the connection.
func (l *link) endedError() error {
	if l.err != nil {
		return fmt.Errorf("the log server ended the connection: %w", l.err)
	}
	return errors.New("the log server closed the connection")
}

// ended returns a channel that is closed when the server ends the
// connection.
func (c *conn) ended() <-chan struct{} {
	if c.l == nil {
		return nil
	}
	return c.l.gone
}

func (c *conn) close() {
	if c.l != nil {
		c.l.Close()
	}
	c.l, c.sent, c.over, c.stands = nil, nil, nil, nil
}

// lost closes the connection, and keeps what was written shortly before it
// ended to send it again.
func (c *conn) lost() {
	end := time.Now()
	select {
	case <-c.l.gone:
		end = c.l.at
	default:
	}
	var again []message
	for _, w := range c.sent {
		if end.Sub(w.at) < c.f.confirm {
			again = append(again, w.message)
		}
	}
	again = append(again, c.again...)
	more := max(0, len(again)-queueSize)
	n := count(again[:more])
	again = again[more:]
	for _, o := range c.over {
		if end.Sub(o.to) < c.f.confirm {
			n += o.n
		}
	}
	c.f.mu.Lock()
	c.f.dropped += n
	c.f.mu.Unlock()
	c.close()
	c.again = again
}

func (c *conn) write(ctx context.Context, m *message) error {
	f := c.f
	if f.target.Scheme == "stdout" {
		if m == nil {
			return nil
		}
		_, err := f.out.Write(fmt.Appendf(nil, "{\"audit\":%s}\n", m.b))
		if err == nil {
			c.wait = minBackoff
			f.result(nil)
		}
		return err
	}
	if c.l != nil {
		select {
		case <-c.l.gone:
			err := c.l.endedError()
			if c.lost(); len(c.again) > 0 {
				return err
			}
			// It was idle, as when the server restarted: nothing is lost, and
			// it stood for long enough, also if nobody looked in time.
			c.wait = minBackoff
			f.result(nil)
		default:
		}
	}
	if m == nil && len(c.again) == 0 {
		return nil
	}
	if c.l == nil {
		if err := c.dial(ctx); err != nil {
			return err
		}
	}
	for len(c.again) > 0 {
		if err := c.send(ctx, c.again[0]); err != nil {
			return err
		}
		c.again = c.again[1:]
	}
	if m == nil {
		return nil
	}
	return c.send(ctx, *m)
}

func (c *conn) send(ctx context.Context, m message) error {
	f, udp := c.f, c.f.target.Scheme == "udp"
	msg := f.syslog(m.b, time.Now())
	if !udp {
		// Octet counting (RFC 6587, RFC 5425).
		msg = append(fmt.Appendf(nil, "%d ", len(msg)), msg...)
	}
	l := c.l
	_ = l.SetWriteDeadline(time.Now().Add(writeTimeout))
	// A context that ends also ends the write.
	stop := context.AfterFunc(ctx, func() { _ = l.SetWriteDeadline(time.Now()) })
	defer stop()
	if _, err := l.Write(msg); err != nil {
		c.lost()
		return err
	}
	if udp {
		c.wait = minBackoff
		f.result(nil)
		return nil
	}
	now, n := time.Now(), 0
	for n < len(c.sent) && now.Sub(c.sent[n].at) >= f.confirm {
		n++
	}
	for ; len(c.sent)-n >= queueSize; n++ {
		c.forget(c.sent[n].n, c.sent[n].at)
	}
	c.sent = append(slices.Delete(c.sent, 0, n), written{m, now})
	return nil
}

// forget counts a message for n entries, written at the given time, which
// cannot be sent again if it turns out to be lost.
func (c *conn) forget(n int, at time.Time) {
	old := 0
	for old < len(c.over) && at.Sub(c.over[old].to) >= c.f.confirm {
		old++
	}
	c.over = slices.Delete(c.over, 0, old)
	// A few counts are enough to tell the recent ones.
	if last := len(c.over) - 1; last >= 0 && at.Sub(c.over[last].from) < c.f.confirm/16 {
		c.over[last].n, c.over[last].to = c.over[last].n+n, at
		return
	}
	c.over = append(c.over, uncertain{n, at, at})
}

func (c *conn) dial(ctx context.Context) error {
	f, t := c.f, c.f.target
	dctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	network, addr := "tcp", net.JoinHostPort(t.Host, t.Port)
	if t.Scheme == "udp" {
		network = "udp"
	}
	d := &net.Dialer{KeepAlive: 30 * time.Second}
	if t.Scheme != "udp" {
		d.Control = limitUnacked
	}
	var nc net.Conn
	var err error
	if t.Scheme == "tls" {
		nc, err = (&tls.Dialer{NetDialer: d, Config: f.tls}).DialContext(dctx, network, addr)
	} else {
		nc, err = d.DialContext(dctx, network, addr)
	}
	if err != nil {
		return err
	}
	l := &link{Conn: nc, gone: make(chan struct{})}
	c.l = l
	if t.Scheme == "udp" {
		return nil
	}
	// A log server sends nothing back; a read ends when it ends the
	// connection, which the next write would not notice.
	go func() {
		_, l.err = io.Copy(io.Discard, nc)
		l.at = time.Now()
		close(l.gone)
	}()
	wait := time.NewTimer(f.settle)
	defer wait.Stop()
	select {
	case <-l.gone:
		err = l.endedError()
	case <-ctx.Done():
		err = ctx.Err()
	case <-wait.C:
		if !f.works() {
			c.stands = time.After(f.confirm)
		}
		return nil
	}
	c.close()
	return err
}

// recent returns how many entries were written less than f.confirm before at,
// so that they may not have been received.
func (c *conn) recent(at time.Time) int {
	n := 0
	for _, w := range c.sent {
		if at.Sub(w.at) < c.f.confirm {
			n += w.n
		}
	}
	for _, o := range c.over {
		if at.Sub(o.to) < c.f.confirm {
			n += o.n
		}
	}
	return n
}

// finish ends the connection once the server has read everything. It
// reports false when something is to be sent again.
func (c *conn) finish(ctx context.Context) bool {
	if c.l == nil || c.f.target.Scheme == "udp" {
		return len(c.again) == 0
	}
	l := c.l
	if w, ok := l.Conn.(interface{ CloseWrite() error }); ok {
		_ = w.CloseWrite() // when it fails, the connection ended, and l.gone says how
	}
	t := time.NewTimer(goodbye)
	defer t.Stop()
	select {
	case <-l.gone:
	case <-ctx.Done():
	case <-t.C:
	}
	select {
	case <-l.gone:
		if l.err != nil {
			c.lost()
		}
	default:
		c.unsure = c.recent(time.Now())
	}
	return len(c.again) == 0
}
