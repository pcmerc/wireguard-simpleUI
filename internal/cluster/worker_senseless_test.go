package cluster

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
)

// A state that can be decrypted, but makes no sense: the worker stops and
// serves nobody, or goes on with what it can use of it. It never serves
// anybody else, and never longer than a day without the main server; when that
// answers, it serves the clients that it should.
func TestWorkerSenselessState(t *testing.T) {
	f := newFakeMain(t)
	dir, box := t.TempDir(), newBox(t)
	dev := mockDevice(t, "wgn")
	mk := sharedDev(t, dir, box, dev)
	tok := f.token(t)
	runUntilServing(t, mk(tok), dev, f.peer)
	file := filepath.Join(dir, StateFile)
	good, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewIdentity(false)
	if err != nil {
		t.Fatal(err)
	}
	day := int64(24 * 3600)
	for _, c := range []struct {
		name string
		make func(st *workerState)
		// what it does without the main server
		stops, serves bool
	}{
		{"as it was", func(*workerState) {}, false, true},
		{"no main server", func(st *workerState) { st.Main = "" }, false, true},
		{"a main server that is no address", func(st *workerState) { st.Main = "%zz\x00 :x" }, false, true},
		{"no certificate of the main server", func(st *workerState) { st.MainCert = nil }, true, false},
		{"text as the certificate of the main server", func(st *workerState) { st.MainCert = []byte("x") }, true, false},
		{"no certificate", func(st *workerState) { st.TLSCert = nil }, true, false},
		{"the certificate of another key", func(st *workerState) { st.TLSCert = other.Cert }, true, false},
		{"a short key", func(st *workerState) { st.TLSKey = st.TLSKey[1:] }, true, false},
		{"no WireGuard key", func(st *workerState) { st.WGKey = "" }, true, false},
		{"no configuration", func(st *workerState) { st.Snapshot = nil }, false, false},
		{"no hash", func(st *workerState) { st.Hash = "" }, false, true},
		{"an empty configuration", func(st *workerState) { st.Snapshot = &core.Snapshot{Enabled: true} }, false, false},
		{"no contact ever", func(st *workerState) { st.LastContact = 0 }, false, false},
		{"a contact before 1970", func(st *workerState) { st.LastContact = math.MinInt64 }, false, false},
		{"a contact at the end of time", func(st *workerState) { st.LastContact = math.MaxInt64 }, false, false},
		{"offline for less than nothing", func(st *workerState) { st.OfflineFor = math.MinInt64 }, false, true},
		{"offline longer than a clock can count", func(st *workerState) { st.OfflineFor = math.MaxInt64 / int64(time.Second) }, false, false},
		{"no limit without a main server", func(st *workerState) {
			st.Snapshot.OfflineLimit = -1
			st.LastContact -= day + 5
		}, false, false},
		{"the main server's clock at the end of time", func(st *workerState) { st.MainTime = math.MaxInt64 }, false, true},
		{"an unknown client address", func(st *workerState) { st.Snapshot.Peers[0].AllowedIPs = []string{"x"} }, false, false},
		{"the same client twice", func(st *workerState) { st.Snapshot.Peers = append(st.Snapshot.Peers, st.Snapshot.Peers[0]) }, false, true},
		// This worker has no firewall, so it cannot restrict anybody.
		{"a list that is not there", func(st *workerState) { st.Snapshot.Peers[0].Filter, st.Snapshot.Peers[0].Within = true, []int{-1, 7} }, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			plain, err := box.Open(strings.TrimSpace(string(good)), aadState)
			if err != nil {
				t.Fatal(err)
			}
			st := &workerState{}
			if err := json.Unmarshal(plain, st); err != nil {
				t.Fatal(err)
			}
			c.make(st)
			b, err := json.Marshal(st)
			if err != nil {
				t.Fatal(err)
			}
			sealed, err := box.Seal(b, aadState)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte(sealed+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			addPeer(t, dev) // somebody's, from before
			f.phase.Store(phaseDown)
			w := mk(tok)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- w.Run(ctx) }()
			if c.stops {
				select {
				case err := <-done:
					if err == nil {
						t.Error("no error")
					} else {
						t.Log(err)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("it runs")
				}
				if got := peersOf(t, dev); len(got) != 0 {
					t.Errorf("stopped, and serves %v", got)
				}
				return
			}
			var want []string
			if c.serves {
				want = []string{f.peer}
			}
			eventually(t, "without the main server", func() bool { return slices.Equal(peersOf(t, dev), want) })
			time.Sleep(150 * time.Millisecond) // some passes of the watchdog
			if got := peersOf(t, dev); !slices.Equal(got, want) {
				t.Errorf("without the main server: %v", got)
			}
			f.phase.Store(phaseValid)
			if strings.Contains(c.name, "no main server") || strings.Contains(c.name, "no address") {
				time.Sleep(200 * time.Millisecond) // it cannot ask
			} else {
				eventually(t, "with the main server", func() bool { return slices.Equal(peersOf(t, dev), []string{f.peer}) })
			}
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
			if got := peersOf(t, dev); len(got) != 0 {
				t.Errorf("stopped, and serves %v", got)
			}
		})
	}
}
