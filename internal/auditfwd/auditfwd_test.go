package auditfwd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

var discard = slog.New(slog.DiscardHandler)

func target(t *testing.T, s string) config.AuditTarget {
	t.Helper()
	tg, err := config.ParseAuditTarget(s)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func entry(n int) *store.AuditEntry {
	return &store.AuditEntry{ID: strconv.Itoa(n), At: int64(n) * 1e9, Actor: "bob", Action: "client.created",
		Target: "line\nbreak \x01 é", Details: "d", IP: "192.0.2.1"}
}

var headRe = regexp.MustCompile(`^<86>1 \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z [!-~]+ wireguard-simpleui \d+ audit - (\{.*\})$`)

// parse checks a syslog message and returns its entry.
func parse(t *testing.T, msg string) Entry {
	t.Helper()
	m := headRe.FindStringSubmatch(msg)
	if m == nil || strings.ContainsAny(msg, "\r\n\x01") {
		t.Fatalf("not one RFC 5424 message on one line: %q", msg)
	}
	var e Entry
	if err := json.Unmarshal([]byte(m[1]), &e); err != nil {
		t.Fatal(err)
	}
	return e
}

// frames reads octet-counted messages from c until it ends or n were read.
func frames(t *testing.T, c net.Conn, n int) []string {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	var out []string
	for len(out) < n {
		l, err := r.ReadString(' ')
		if err != nil {
			t.Fatalf("after %d messages: %v", len(out), err)
		}
		size, err := strconv.Atoi(strings.TrimSpace(l))
		if err != nil {
			t.Fatal(err)
		}
		b := make([]byte, size)
		if _, err := io.ReadFull(r, b); err != nil {
			t.Fatal(err)
		}
		out = append(out, string(b))
	}
	return out
}

func closeNow(t *testing.T, f *Forwarder) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	f.Close(ctx)
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func accept(t *testing.T, l net.Listener) net.Conn {
	t.Helper()
	_ = l.(*net.TCPListener).SetDeadline(time.Now().Add(10 * time.Second))
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// quick returns a running Forwarder that counts entries as received after
// confirm.
func quick(t *testing.T, to, ca string, log *slog.Logger, confirm time.Duration) *Forwarder {
	t.Helper()
	f, err := prepare(target(t, to), ca, log)
	if err != nil {
		t.Fatal(err)
	}
	f.confirm, f.settle = confirm, 50*time.Millisecond
	f.start()
	return f
}

// waitErr waits until the state is failing, or no longer is.
func waitErr(t *testing.T, f *Forwarder, failing bool) string {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if st := f.Status(); (st.Err != "") == failing {
			return st.Err
		}
		if time.Now().After(deadline) {
			t.Fatalf("still %+v", f.Status())
		}
	}
}

func ids(t *testing.T, msgs []string) string {
	t.Helper()
	var out []string
	for _, m := range msgs {
		out = append(out, parse(t, m).ID)
	}
	return strings.Join(out, " ")
}

func TestTCP(t *testing.T) {
	t.Parallel()
	l := listen(t)
	f := quick(t, "tcp://"+l.Addr().String(), "", discard, 100*time.Millisecond)
	f.Send(entry(1))
	f.Send(entry(2))
	c := accept(t, l)
	for i, m := range frames(t, c, 2) {
		if e := parse(t, m); e != EntryOf(entry(i+1)) {
			t.Errorf("message %d: %+v", i+1, e)
		}
	}
	// The log server restarts long after the last entry: the next one
	// arrives on a new connection, alone.
	time.Sleep(200 * time.Millisecond)
	c.Close()
	time.Sleep(50 * time.Millisecond)
	f.Send(entry(3))
	c = accept(t, l)
	if e := parse(t, frames(t, c, 1)[0]); e.ID != "3" {
		t.Errorf("after the restart: %+v", e)
	}
	if st := f.Status(); st.Err != "" || !strings.HasPrefix(st.Target, "tcp://127.0.0.1:") {
		t.Errorf("status %+v", st)
	}
	// Entries queued when the server stops still go out.
	f.Send(entry(4))
	closeNow(t, f)
	if e := parse(t, frames(t, c, 1)[0]); e.ID != "4" {
		t.Errorf("at the end: %+v", e)
	}
	f.Send(entry(5)) // after Close: ignored
}

// What was written shortly before the server ended the connection may be
// lost: it is sent again, in order, and meanwhile the state says so.
func TestSentAgain(t *testing.T) {
	t.Parallel()
	l := listen(t)
	f := quick(t, "tcp://"+l.Addr().String(), "", discard, time.Second)
	f.Send(entry(1))
	c := accept(t, l)
	frames(t, c, 1)
	time.Sleep(1200 * time.Millisecond)
	f.Send(entry(2))
	f.Send(entry(3))
	frames(t, c, 2)
	c.Close()
	if msg := waitErr(t, f, true); msg != "the log server closed the connection" {
		t.Errorf("the state says %q", msg)
	}
	f.Send(entry(4))
	c = accept(t, l)
	if got := ids(t, frames(t, c, 3)); got != "2 3 4" {
		t.Errorf("on the next connection: %s, want 2 3 4", got)
	}
	// It works again only once the connection stood for a while.
	if f.Status().Err == "" {
		t.Error("counted as working at once")
	}
	waitErr(t, f, false)
	closeNow(t, f)
}

// A proxy in front of a stopped log server accepts connections and closes
// them: nothing is written into the void, and nothing lost.
func TestAcceptedAndClosed(t *testing.T) {
	t.Parallel()
	l := listen(t)
	f := quick(t, "tcp://"+l.Addr().String(), "", discard, time.Second)
	for i := range 5 {
		f.Send(entry(i + 1))
	}
	for range 2 {
		c := accept(t, l)
		c.Close()
		waitErr(t, f, true)
	}
	if got := ids(t, frames(t, accept(t, l), 5)); got != "1 2 3 4 5" {
		t.Errorf("sent %s", got)
	}
	closeNow(t, f)
}

type records struct {
	mu  sync.Mutex
	out bytes.Buffer
}

func (r *records) Write(b []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.out.Write(b)
}

func (r *records) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.out.String()
}

// What could not be sent before the stop is counted in the log.
func TestCloseCounts(t *testing.T) {
	t.Parallel()
	l := listen(t)
	l.Close()
	var log records
	f := quick(t, "tcp://"+l.Addr().String(), "", slog.New(slog.NewTextHandler(&log, nil)), time.Second)
	for i := range 10 {
		f.Send(entry(i))
	}
	waitErr(t, f, true)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	f.Close(ctx)
	if !strings.Contains(log.String(), "before the stop") || !strings.Contains(log.String(), "entries=10") {
		t.Errorf("logged %s", log.String())
	}
}

type stuck struct{ free chan struct{} }

func (s stuck) Write(b []byte) (int, error) { <-s.free; return len(b), nil }

// An output that nobody reads does not hold up the stop.
func TestCloseStuckOutput(t *testing.T) {
	t.Parallel()
	f, err := prepare(target(t, "stdout"), "", discard)
	if err != nil {
		t.Fatal(err)
	}
	free := make(chan struct{})
	defer close(free)
	f.out = stuck{free}
	f.start()
	f.Send(entry(1))
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	f.Close(ctx)
	if d := time.Since(start); d > stopWait+2*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestUDPAndStdout(t *testing.T) {
	t.Parallel()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	f, err := New(target(t, "udp://"+pc.LocalAddr().String()), "", discard)
	if err != nil {
		t.Fatal(err)
	}
	f.Send(entry(1))
	b := make([]byte, 65535)
	_ = pc.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, _, err := pc.ReadFrom(b)
	if err != nil {
		t.Fatal(err)
	}
	if e := parse(t, string(b[:n])); e != EntryOf(entry(1)) {
		t.Errorf("udp: %+v", e)
	}
	closeNow(t, f)

	var out bytes.Buffer
	if f, err = prepare(target(t, "stdout"), "", discard); err != nil {
		t.Fatal(err)
	}
	f.out = &out
	f.Send(entry(1))
	f.Send(entry(2))
	f.start()
	closeNow(t, f)
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines: %q", len(lines), out.String())
	}
	var got struct{ Audit Entry }
	if err := json.Unmarshal([]byte(lines[1]), &got); err != nil || got.Audit != EntryOf(entry(2)) {
		t.Errorf("stdout: %+v, %v", got, err)
	}
}

// Sending never blocks: when the log server is away for long, the oldest
// entries make room, and the server learns how many are missing.
func TestQueueFull(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close() // nothing listens
	f, err := prepare(target(t, "tcp://"+addr), "", discard)
	if err != nil {
		t.Fatal(err)
	}
	f.queue, f.confirm = make(chan []byte, 3), 100*time.Millisecond
	f.start()
	f.Send(entry(1))
	waitErr(t, f, true)
	start := time.Now()
	for i := 2; i <= 10; i++ {
		f.Send(entry(i))
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("sending took %s", d)
	}
	if l, err = net.Listen("tcp", addr); err != nil {
		t.Skip("the port was taken meanwhile")
	}
	defer l.Close()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var got []string
	for _, m := range frames(t, c, 5) {
		e := parse(t, m)
		if e.Action == "audit.forward_dropped" {
			e.ID = strings.Fields(e.Details)[0] + " missing"
		}
		got = append(got, e.ID)
	}
	if want := "[1 6 missing 8 9 10]"; fmt.Sprint(got) != want {
		t.Errorf("got %v, want %s", got, want)
	}
	waitErr(t, f, false)
	closeNow(t, f)
}

// A server that ends the connection once it is known to work, and before that
// was noted, does not look like one that fails.
func TestEndedOnceConfirmed(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	f, err := prepare(target(t, "tcp://"+l.Addr().String()), "", discard)
	if err != nil {
		t.Fatal(err)
	}
	f.confirm, f.settle = 50*time.Millisecond, time.Millisecond
	f.result(errors.New("away"))
	c := &conn{f: f}
	if err := c.write(t.Context(), &message{[]byte("{}"), 1}); err != nil {
		t.Fatal(err)
	}
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * f.confirm)
	server.Close()
	<-c.ended()
	if err := c.write(t.Context(), nil); err != nil || f.Status().Err != "" {
		t.Errorf("%v, %+v", err, f.Status())
	}
}

// Close ends in time also when the log server cannot be reached.
func TestCloseUnreachable(t *testing.T) {
	t.Parallel()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	f, err := New(target(t, "tcp://"+addr), "", discard)
	if err != nil {
		t.Fatal(err)
	}
	f.Send(entry(1))
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	f.Close(ctx)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
}

// certFor returns a self-signed certificate for ip, and a file with it.
func certFor(t *testing.T, ip string) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "log"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP(ip)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, file
}

// With TLS 1.3 a server that wants a certificate of its clients refuses
// this one only after the handshake: that is a failure, not a delivery.
func TestTLSRefusedLate(t *testing.T) {
	t.Parallel()
	crt, ca := certFor(t, "127.0.0.1")
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{crt}, ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = io.ReadAll(conn)
			conn.Close()
		}
	}()
	var log records
	f := quick(t, "tls://"+l.Addr().String(), ca, slog.New(slog.NewTextHandler(&log, nil)), time.Second)
	f.Send(entry(1))
	if msg := waitErr(t, f, true); !strings.Contains(msg, "certificate") {
		t.Errorf("the state says %q", msg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	f.Close(ctx)
	if !strings.Contains(log.String(), "entries=1") {
		t.Errorf("logged %s", log.String())
	}
}

// With tls the server must prove its name with a certificate of the given
// authorities; nothing is sent to another one.
func TestTLS(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, ip string
		trust    bool
		ok       bool
	}{
		{"trusted", "127.0.0.1", true, true},
		{"another name", "192.0.2.9", true, false},
		{"unknown authority", "127.0.0.1", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			crt, file := certFor(t, c.ip)
			l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{crt}})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			ca := ""
			if c.trust {
				ca = file
			}
			f, err := New(target(t, "tls://"+l.Addr().String()), ca, discard)
			if err != nil {
				t.Fatal(err)
			}
			got := make(chan string, 1)
			go func() {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				b, _ := io.ReadAll(conn)
				got <- string(b)
			}()
			f.Send(entry(1))
			if !c.ok {
				waitErr(t, f, true)
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				f.Close(ctx)
				if b := <-got; b != "" {
					t.Errorf("sent %q", b)
				}
				return
			}
			closeNow(t, f)
			_, msg, _ := strings.Cut(<-got, " ")
			if e := parse(t, msg); e.ID != "1" {
				t.Errorf("%+v", e)
			}
		})
	}
	if _, err := New(target(t, "tls://127.0.0.1"), filepath.Join(t.TempDir(), "missing"), discard); err == nil {
		t.Error("a missing CA file is accepted")
	}
}

// readAll returns the entries that arrive on c until it is quiet for d.
func readAll(t *testing.T, c net.Conn, d time.Duration) []Entry {
	t.Helper()
	var out []Entry
	r := bufio.NewReader(c)
	for {
		_ = c.SetReadDeadline(time.Now().Add(d))
		size, err := r.ReadString(' ')
		if err != nil {
			return out
		}
		n, err := strconv.Atoi(strings.TrimSpace(size))
		if err != nil {
			t.Fatalf("frame %q", size)
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return out
		}
		out = append(out, parse(t, string(b)))
	}
}

// Something before a log server that is away takes more entries than can be
// sent again: those that are lost for that are counted.
func TestLostEntriesAreCounted(t *testing.T) {
	for name, burst := range map[string]int{"at once": 3000, "over several attempts": 2000} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := listen(t)
			f := quick(t, "tcp://"+l.Addr().String(), "", discard, 15*time.Second)
			sent := 0
			send := func() {
				for range burst {
					sent++
					f.Send(entry(sent))
				}
			}
			if burst == 3000 {
				send()
				c := accept(t, l)
				readAll(t, c, 200*time.Millisecond)
				send()
				readAll(t, c, 200*time.Millisecond)
				c.Close()
				waitErr(t, f, true)
			} else {
				for range 3 {
					send()
					c := accept(t, l)
					readAll(t, c, 200*time.Millisecond)
					c.Close()
					waitErr(t, f, true)
				}
			}
			have, counted := map[string]bool{}, 0
			c := accept(t, l)
			for _, e := range readAll(t, c, time.Second) {
				if e.Action == "audit.forward_dropped" {
					var n int
					_, _ = fmt.Sscan(e.Details, &n)
					counted += n
				} else {
					have[e.ID] = true
				}
			}
			if missing := sent - len(have); missing == 0 || counted != missing {
				t.Errorf("%d of %d entries are missing, %d are counted", missing, sent, counted)
			}
			closeNow(t, f)
		})
	}
}

// Entries of a steady stream that were surely received do not count.
func TestForgetOld(t *testing.T) {
	c := &conn{f: &Forwarder{confirm: 16 * time.Second}}
	start := time.Now()
	for i := range 40 {
		c.forget(1, start.Add(time.Duration(i)*time.Second/2))
	}
	n := 0
	for _, o := range c.over {
		n += o.n
	}
	if n < 32 || n > 34 || len(c.over) > 18 {
		t.Errorf("%d entries in %d counts", n, len(c.over))
	}
	// The last entry of a count says until when it matters.
	c.over = nil
	c.forget(1, start)
	c.forget(1, start.Add(900*time.Millisecond))
	c.forget(1, start.Add(16500*time.Millisecond))
	if len(c.over) != 2 || c.over[0].n != 2 {
		t.Errorf("%+v", c.over)
	}
}

// Forwarding that works from the start is known to work, once a connection
// has stood for long enough.
func TestKnownToWork(t *testing.T) {
	l := listen(t)
	f := quick(t, "tcp://"+l.Addr().String(), "", discard, 300*time.Millisecond)
	f.Send(entry(1))
	c := accept(t, l)
	readAll(t, c, 100*time.Millisecond)
	if st := f.Status(); st.Known {
		t.Errorf("known at once: %+v", st)
	}
	for deadline := time.Now().Add(10 * time.Second); !f.Status().Known; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not known")
		}
	}
	if st := f.Status(); st.Err != "" {
		t.Errorf("%+v", st)
	}
	closeNow(t, f)
}

// An entry that says that others were left out counts as those when it is
// lost itself, whether it can be sent again or not.
func TestLostGapCounts(t *testing.T) {
	entry := func(n int) written { return written{message{[]byte("{}"), n}, time.Now()} }
	newConn := func() *conn {
		c := &conn{f: &Forwarder{confirm: time.Minute}}
		a, b := net.Pipe()
		t.Cleanup(func() { b.Close() })
		c.l = &link{Conn: a, gone: make(chan struct{})}
		return c
	}
	// More than can be sent again: the oldest ones are lost.
	c := newConn()
	c.sent = append(c.sent, entry(500), entry(1))
	for range queueSize {
		c.sent = append(c.sent, entry(1))
	}
	c.lost()
	if n := c.f.takeDropped(); n != 501 || len(c.again) != queueSize {
		t.Errorf("%d counted as lost, want 501; %d to send again", n, len(c.again))
	}
	// Written too long ago to be kept, but not yet known to have arrived.
	c = newConn()
	c.forget(500, time.Now())
	c.forget(1, time.Now())
	c.lost()
	if n := c.f.takeDropped(); n != 501 {
		t.Errorf("%d counted as lost, want 501", n)
	}
	if n := count([]message{{nil, 500}, {nil, 1}}); n != 501 {
		t.Errorf("count: %d", n)
	}
}

// A name in a failed sign-in is anyone's text, and whoever watches the log
// server's output may do so in a terminal.
func TestHiddenCharactersAreEscaped(t *testing.T) {
	const text = "a\u009b31mb\u007fc\u202ed\U000e0041é\"\n"
	b, err := json.Marshal(Entry{Target: text})
	if err != nil {
		t.Fatal(err)
	}
	b = plain(b)
	if bytes.ContainsFunc(b, func(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf) }) || !bytes.Contains(b, []byte(`a\u009b31mb\u007fc\u202ed\udb40\udc41é\"\n`)) {
		t.Errorf("%q", b)
	}
	var e Entry
	if err := json.Unmarshal(b, &e); err != nil || e.Target != text {
		t.Errorf("%q, %v", e.Target, err)
	}
}
