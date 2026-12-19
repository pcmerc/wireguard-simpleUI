package cluster

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// Junk join attempts from a new worker's address use up the address's
// allowance, but not the worker's: its token is pending, so it is limited
// on its own.
func TestNeighbourCannotBlockJoin(t *testing.T) {
	m := newMain(t) // the shipped join limit
	l := m.location(t, "fra")
	tok := m.token(t, l)
	junk, err := NewIdentity(false)
	if err != nil {
		t.Fatal(err)
	}
	ac := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true,
		Certificates: []tls.Certificate{junk.TLSCertificate()}, MinVersion: tls.VersionTLS13}}}
	limited := 0
	for range 2 * joinsPerMinute {
		body, _ := json.Marshal(joinRequest{Secret: secure.RandomBytes(32), PublicKey: "x", Implementation: "mock", Version: "0.0.0"})
		resp, err := ac.Post("https://"+m.addr+pathJoin, "application/json", strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited == 0 {
		t.Fatal("junk joins were not limited")
	}
	w := newWorker(t, t.TempDir(), newBox(t), tok) // from the same address
	if _, err := w.join(context.Background(), nil); err != nil {
		t.Fatalf("the worker could not join after junk joins from its address: %v", err)
	}
}

// While the locations cannot be read, the pins read last still count, also
// after a join asked for a new reading, and a new reading is tried every
// pinsRetry, not every pinsRefresh.
func TestPinsKeptWhileReadingFails(t *testing.T) {
	ctx := context.Background()
	m := newMain(t)
	l := m.location(t, "fra")
	joinedClient(t, m, m.token(t, l))
	l, err := m.svc.Store.GetLocation(ctx, l.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !m.srv.knownPin(ctx, l.TLSPin) {
		t.Fatal("the joined worker's pin is not known")
	}
	m.srv.forgetPins()
	m.svc.Store.Close()
	if !m.srv.knownPin(ctx, l.TLSPin) {
		t.Fatal("a failed reading dropped the known pins")
	}
	m.srv.pinsMu.Lock()
	failed, at := m.srv.pinsFailed, m.srv.pinsAt
	m.srv.pinsAt = at.Add(-pinsRetry - time.Second)
	m.srv.pinsMu.Unlock()
	if !failed {
		t.Fatal("the reading did not fail")
	}
	m.srv.knownPin(ctx, l.TLSPin)
	m.srv.pinsMu.Lock()
	retried := m.srv.pinsAt.After(at)
	m.srv.pinsMu.Unlock()
	if !retried {
		t.Fatal("no new reading after pinsRetry while the last one failed")
	}
}
