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
	"testing"
	"time"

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

func TestTCP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	f, err := New(target(t, "tcp://"+l.Addr().String()), "", discard)
	if err != nil {
		t.Fatal(err)
	}
	f.Send(entry(1))
	f.Send(entry(2))
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	for i, m := range frames(t, c, 2) {
		if e := parse(t, m); e != EntryOf(entry(i+1)) {
			t.Errorf("message %d: %+v", i+1, e)
		}
	}
	// The log server restarts: the next entry arrives on a new connection.
	c.Close()
	time.Sleep(50 * time.Millisecond)
	f.Send(entry(3))
	if c, err = l.Accept(); err != nil {
		t.Fatal(err)
	}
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

func TestUDPAndStdout(t *testing.T) {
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
	f = &Forwarder{target: target(t, "stdout"), out: &out, log: discard, queue: make(chan []byte, 4), done: make(chan struct{}), stop: func() {}}
	f.Send(entry(1))
	f.Send(entry(2))
	go f.run(context.Background())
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
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close() // nothing listens
	f := &Forwarder{target: target(t, "tcp://"+addr), log: discard, host: "h", queue: make(chan []byte, 3), done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	f.stop = cancel
	go f.run(ctx)
	f.Send(entry(1))
	for deadline := time.Now().Add(10 * time.Second); f.Status().Err == ""; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the failure is not reported")
		}
	}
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
	if f.Status().Err != "" {
		t.Errorf("still failing: %+v", f.Status())
	}
	closeNow(t, f)
}

// Close ends in time also when the log server cannot be reached.
func TestCloseUnreachable(t *testing.T) {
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

// With tls the server must prove its name with a certificate of the given
// authorities; nothing is sent to another one.
func TestTLS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := func(ip string) tls.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "log"}, IsCA: true, BasicConstraintsValid: true,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP(ip)}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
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
			crt := cert(c.ip)
			l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{crt}})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			ca := ""
			if c.trust {
				ca = filepath.Join(t.TempDir(), "ca.pem")
				if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: crt.Certificate[0]}), 0o600); err != nil {
					t.Fatal(err)
				}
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
				for deadline := time.Now().Add(10 * time.Second); f.Status().Err == ""; time.Sleep(5 * time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatal("no error reported")
					}
				}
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
