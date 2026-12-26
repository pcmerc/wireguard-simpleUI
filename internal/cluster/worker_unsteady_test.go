package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// unsteadyMain is a main server that answers as how says.
type unsteadyMain struct {
	mu    sync.Mutex
	how   string
	peers []core.SnapshotPeer
	// asked counts the requests for a configuration that were answered.
	asked atomic.Int64
}

func (m *unsteadyMain) set(how string, peers []core.SnapshotPeer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.how, m.peers = how, peers
}

func (m *unsteadyMain) config(w http.ResponseWriter, r *http.Request) {
	defer m.asked.Add(1)
	m.mu.Lock()
	how := m.how
	s := &core.Snapshot{Location: "loc", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"},
		FirewallBackend: firewall.BackendNone, OfflineLimit: 3600, Peers: m.peers}
	m.mu.Unlock()
	hash := s.Hash()
	switch how {
	case "slow":
		time.Sleep(30 * time.Millisecond)
	case "refuses":
		writeJSON(w, http.StatusUnauthorized, errorResponse{"removed"})
		return
	case "error":
		writeJSON(w, http.StatusInternalServerError, errorResponse{"down"})
		return
	case "page":
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("<html>" + strings.Repeat("x", 5000)))
		return
	case "elsewhere":
		http.Redirect(w, r, "/v1/other", http.StatusFound)
		return
	case "forbidden":
		writeJSON(w, http.StatusForbidden, errorResponse{"no"})
		return
	case "MTU":
		s.MTU = 100
	case "addresses":
		s.Addresses = nil
	case "no hash":
		hash = ""
	}
	if r.URL.Query().Get("have") == hash && hash != "" {
		time.Sleep(10 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	b, _ := json.Marshal(configResponse{Hash: hash, Snapshot: s})
	switch how {
	case "half": // and the connection ends
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		_, _ = w.Write(b[:len(b)/2])
		panic(http.ErrAbortHandler)
	case "cut":
		b = b[:len(b)/2]
	case "types":
		b, _ = json.Marshal(map[string]any{"hash": hash, "snapshot": map[string]any{"location": "loc", "enabled": true, "peers": "x"}})
	case "nothing":
		b = []byte("null")
	case "reset":
		panic(http.ErrAbortHandler)
	}
	_, _ = w.Write(b)
}

// failDev is a device that refuses changes of its peers while fail is set.
type failDev struct {
	wg.Device
	fail atomic.Bool
}

func (d *failDev) Sync(ctx context.Context, cfg wg.DeviceConfig) error {
	if d.fail.Load() {
		return errors.New("wg syncconf: exit status 1")
	}
	return d.Device.Sync(ctx, cfg)
}

// Through answers of every bad kind, writes and changes of the device that
// fail, and restarts, a worker serves the clients of the last configuration
// that it could take, none after a refusal, and those of the main server once
// it answers again.
func TestWorkerThroughBadAnswers(t *testing.T) {
	bad := []string{"error", "page", "elsewhere", "forbidden", "MTU", "addresses", "no hash", "half", "cut", "types", "nothing", "reset"}
	for i := range 4 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			seed := rand.Uint64()
			rnd := rand.New(rand.NewPCG(seed, 0))
			var all []core.SnapshotPeer
			for n := range 6 {
				kp, _ := wg.GenerateKeyPair()
				all = append(all, core.SnapshotPeer{ID: fmt.Sprintf("a%d", n), PublicKey: kp.Public, AllowedIPs: []string{fmt.Sprintf("10.8.0.%d/32", n+2)}})
			}
			some := func() []core.SnapshotPeer {
				var out []core.SnapshotPeer
				for _, p := range all {
					if rnd.IntN(2) == 0 {
						out = append(out, p)
					}
				}
				return out
			}
			keysOf := func(ps []core.SnapshotPeer) []string {
				var out []string
				for _, p := range ps {
					out = append(out, p.PublicKey)
				}
				slices.Sort(out)
				return out
			}
			m := &unsteadyMain{how: "well", peers: all}
			id, err := NewIdentity(true)
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			mux.HandleFunc("POST /v1/join", func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, http.StatusOK, joinResponse{Location: "loc", Name: "loc"})
			})
			mux.HandleFunc("GET /v1/config", m.config)
			mux.HandleFunc("POST /v1/status", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
			ts := httptest.NewUnstartedServer(mux)
			ts.TLS = TLSConfig(id)
			ts.Config.ErrorLog = nil
			ts.StartTLS()
			defer ts.Close()
			tok, err := EncodeToken(strings.TrimPrefix(ts.URL, "https://"), secure.RandomBytes(32), id.Cert)
			if err != nil {
				t.Fatal(err)
			}

			dir, box := t.TempDir(), newBox(t)
			dev := &failDev{Device: mockDevice(t, "wgu"+strconv.Itoa(i))}
			var w *Worker
			var stop func()
			run := func() {
				// Until it has started, a state that cannot be saved makes it stop.
				defer eventually(t, "started", func() bool { w.mu.Lock(); defer w.mu.Unlock(); return w.st != nil })
				w = sharedDev(t, dir, box, dev)(tok)
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan error, 1)
				go func(w *Worker) { done <- w.Run(ctx) }(w)
				stop = func() {
					cancel()
					if err := <-done; err != nil {
						t.Error(err)
					}
				}
			}
			run()
			defer func() { stop() }()
			var trace []string
			is := func(what string, want []string) {
				t.Helper()
				deadline := time.Now().Add(8 * time.Second)
				for !slices.Equal(peersOf(t, dev), want) {
					if time.Now().After(deadline) {
						t.Fatalf("seed %d: %s: serves %d, not %d; %v", seed, what, len(peersOf(t, dev)), len(want), trace)
					}
					time.Sleep(5 * time.Millisecond)
				}
			}
			is("start", keysOf(all))
			serves := keysOf(all)
			refused, full := false, false
			tmp := dir + "/" + StateFile + ".tmp"
			for range 40 {
				step := bad[rnd.IntN(len(bad))]
				switch rnd.IntN(8) {
				case 0, 1:
					step = "well"
				case 2:
					step = "slow"
				case 3:
					step = "refuses"
				case 4:
					step = "restart"
				case 5:
					step = "disk"
				case 6:
					step = "device"
				}
				trace = append(trace, step)
				switch step {
				case "well", "slow":
					ps := some()
					m.set(step, ps)
					serves, refused = keysOf(ps), false
					is(step, serves)
				case "refuses":
					m.set(step, some())
					serves, refused = nil, true
					is(step, nil)
				case "restart":
					if full {
						_ = os.Remove(tmp)
						full = false
					}
					// What was not saved is saved when the disk has room.
					eventually(t, "saved", func() bool { w.mu.Lock(); defer w.mu.Unlock(); return !w.unsaved })
					m.set(bad[rnd.IntN(len(bad))], some())
					stop()
					is("stopped", nil)
					run()
					is(step, serves)
				case "disk":
					// A directory in the way of the file that is written.
					if full {
						_ = os.Remove(tmp)
					} else if err := os.Mkdir(tmp, 0o700); err != nil {
						t.Fatal(err)
					}
					full = !full
				case "device":
					// It cannot be changed, then it can.
					ps := some()
					dev.fail.Store(true)
					m.set("well", ps)
					n := m.asked.Load()
					eventually(t, "asked", func() bool { return m.asked.Load() >= n+2 })
					was, wants := serves, keysOf(ps)
					for _, k := range peersOf(t, dev) {
						if !slices.Contains(was, k) && !slices.Contains(wants, k) {
							t.Fatalf("seed %d: serves a client of neither; %v", seed, trace)
						}
					}
					dev.fail.Store(false)
					serves, refused = wants, false
					is(step, serves)
				default:
					n := m.asked.Load()
					m.set(step, some())
					eventually(t, "asked", func() bool { return m.asked.Load() >= n+3 })
					time.Sleep(20 * time.Millisecond)
					is(step, serves)
				}
				if refused { // it asks again after a while only: a restart asks at once
					if full {
						_ = os.Remove(tmp)
						full = false
					}
					eventually(t, "saved", func() bool { w.mu.Lock(); defer w.mu.Unlock(); return !w.unsaved })
					stop()
					m.set("error", some())
					run()
					refused = false
				}
			}
		})
	}
}
