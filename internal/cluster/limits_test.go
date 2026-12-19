package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// Requests with an unknown key are limited per address, but a known
// worker on the same address (NAT, a shared IPv6 /64) is not held back by
// them.
func TestKnownWorkerNotLimitedByItsAddress(t *testing.T) {
	m := newMain(t)
	m.srv.addresses = auth.NewRateLimiter(addressRequestsPerMinute) // the shipped limit
	l := m.location(t, "fra")
	worker := joinedClient(t, m, m.token(t, l)) // from 127.0.0.1
	status := func() int {
		resp, err := worker.Post("https://"+m.addr+pathStatus, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := status(); code != http.StatusNoContent {
		t.Fatalf("before: %d", code)
	}

	// A neighbour on the same address, with any self-signed certificate.
	attacker, _ := NewIdentity(false)
	ac := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true,
		Certificates: []tls.Certificate{attacker.TLSCertificate()}, MinVersion: tls.VersionTLS13}}}
	var sent, limited atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// Until the address's budget is spent (the limiter refills 20/s).
			for limited.Load() < 16 && sent.Add(1) <= 5000 {
				resp, err := ac.Get("https://" + m.addr + pathConfig)
				if err != nil {
					continue
				}
				if resp.StatusCode == http.StatusTooManyRequests {
					limited.Add(1)
				}
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	ac.CloseIdleConnections()
	code := status()
	if limited.Load() == 0 {
		t.Fatal("the unknown key was not rate limited")
	}
	if code != http.StatusNoContent {
		t.Errorf("a known worker got %d after requests of an unknown key from its address", code)
	}
}

func TestWorkerAPIOnlyHTTP1(t *testing.T) {
	m := newMain(t)
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.srv.Serve(ctx, addr, m.id)
	id, _ := NewIdentity(false)
	dial := func(protos ...string) (*tls.Conn, error) {
		var c *tls.Conn
		var err error
		for range 50 {
			c, err = tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, NextProtos: protos,
				Certificates: []tls.Certificate{id.TLSCertificate()}, MinVersion: tls.VersionTLS13})
			if err == nil || !strings.Contains(err.Error(), "connection refused") {
				return c, err
			}
			time.Sleep(50 * time.Millisecond)
		}
		return c, err
	}
	c, err := dial("h2", "http/1.1")
	if err != nil {
		t.Fatal(err)
	}
	if p := c.ConnectionState().NegotiatedProtocol; p != "http/1.1" {
		t.Errorf("negotiated %q", p)
	}
	c.Close()
	if c, err := dial("h2"); err == nil {
		c.Close()
		t.Errorf("a client offering only h2 negotiated %q", c.ConnectionState().NegotiatedProtocol)
	}
}

// A report read while the location gets a new worker is not recorded: the
// replaced worker's status and version would show the location online.
//
// gateCtx blocks once, at the first Done() call made from servedKeys that
// is not under database/sql's pool lock.
type gateCtx struct {
	context.Context
	once    sync.Once
	reached chan struct{}
	release chan struct{}
}

func (c *gateCtx) Done() <-chan struct{} {
	pcs := make([]uintptr, 64)
	n := runtime.Callers(2, pcs)
	frames := runtime.CallersFrames(pcs[:n])
	first, inServed := "", false
	for {
		f, more := frames.Next()
		if first == "" {
			first = f.Function
		}
		if strings.Contains(f.Function, "(*Service).servedKeys") {
			inServed = true
		}
		if !more {
			break
		}
	}
	if inServed && !strings.HasSuffix(first, "database/sql.(*DB).conn") {
		c.once.Do(func() {
			close(c.reached)
			<-c.release
		})
	}
	return c.Context.Done()
}

func TestReplacedWorkerReportDuringJoin(t *testing.T) {
	ctx := context.Background()
	m := newMain(t)
	l := m.location(t, "fra")
	w := newWorker(t, t.TempDir(), newBox(t), m.token(t, l))
	st, err := w.join(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldCert, err := x509.ParseCertificate(st.TLSCert)
	if err != nil {
		t.Fatal(err)
	}

	gate := &gateCtx{Context: ctx, reached: make(chan struct{}), release: make(chan struct{})}
	body := `{"version":"0.0.1-replaced","implementation":"mock","applied":"","peers":[]}`
	req := httptest.NewRequest(http.MethodPost, pathStatus, io.NopCloser(bytes.NewReader([]byte(body)))).WithContext(gate)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{oldCert}}
	req.RemoteAddr = "198.51.100.7:40000"
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { m.srv.Handler().ServeHTTP(rec, req); close(done) }()
	select {
	case <-gate.reached:
	case <-done:
		t.Fatalf("the report finished without reaching servedKeys: %d %s", rec.Code, rec.Body)
	case <-time.After(10 * time.Second):
		t.Fatal("the report did not reach servedKeys")
	}

	// The report passed the pin check; now the location gets a new worker
	// (the old one was stolen).
	secret, _, err := m.svc.CreateJoinToken(ctx, l)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := wg.GenerateKeyPair()
	newPin := strings.Repeat("ab", 32)
	if _, err := m.svc.JoinLocation(ctx, core.JoinRequest{Secret: secret, Pin: newPin, PublicKey: kp.Public, Implementation: "mock", Version: "0.7.2"}, "203.0.113.1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.svc.LocationStatusOf(l.ID); ok {
		t.Fatal("the join did not reset the status")
	}
	close(gate.release)
	<-done

	cur, _ := m.svc.Store.GetLocation(ctx, l.ID)
	stat, ok := m.svc.LocationStatusOf(l.ID)
	if rec.Code != http.StatusUnauthorized || ok || cur.AppVersion == "0.0.1-replaced" || cur.TLSPin != newPin {
		t.Errorf("replaced worker's report: HTTP %d; status after the join %+v (present %v); stored version %q", rec.Code, stat, ok, cur.AppVersion)
	}
}
