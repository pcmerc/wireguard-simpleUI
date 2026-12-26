package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/cluster"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

func TestWaitRunWaitsAfterCancel(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	var saved atomic.Bool
	go func() {
		<-ctx.Done()
		time.Sleep(200 * time.Millisecond) // Run's last save
		saved.Store(true)
		errCh <- nil
	}()
	cancel()
	if err := waitRun(ctx, errCh, 5*time.Second, log); err != nil {
		t.Fatal(err)
	}
	if !saved.Load() {
		t.Fatal("waitRun returned before Run")
	}

	// Run failing on its own is returned at once.
	errCh <- errors.New("boom")
	if err := waitRun(context.Background(), errCh, time.Second, log); err == nil || err.Error() != "boom" {
		t.Fatalf("error %v", err)
	}

	// A Run that does not stop is not waited for forever.
	start := time.Now()
	if err := waitRun(ctx, make(chan error), 100*time.Millisecond, log); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("waited %v", d)
	}
}

// TestWorkerProcess is the worker process of TestWorkerStopKeepsOfflineTime:
// it runs runWorker as run() does, and exits when it returns, as main does.
func TestWorkerProcess(t *testing.T) {
	if os.Getenv("WGSUI_TEST_WORKER_PROCESS") != "1" {
		t.Skip("started by TestWorkerStopKeepsOfflineTime")
	}
	dir := os.Getenv("WGSUI_TEST_WORKER_DIR")
	master, err := secure.LoadOrCreateMasterKey(filepath.Join(dir, "secret.key"), "")
	if err != nil {
		os.Exit(3)
	}
	box, _ := secure.NewBox(master)
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.Listen = "127.0.0.1:0"
	cfg.WireGuard.Implementation = "mock"
	cfg.Cluster.Mode = config.ModeWorker
	cfg.Cluster.JoinToken = os.Getenv("WGSUI_TEST_WORKER_TOKEN")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err = runWorker(ctx, cfg, slog.New(slog.NewTextHandler(os.Stderr, nil)), box, nil)
	stop()
	if err != nil {
		os.Exit(1)
	}
	os.Exit(0) // as main: the process ends whatever goroutines still run
}

type workerState struct {
	LastContact int64  `json:"last_contact"`
	OfflineFor  int64  `json:"offline_for"`
	Hash        string `json:"hash"`
}

// TestWorkerStopKeepsOfflineTime stops a worker process with SIGTERM, as
// systemd and Docker do, while the main server is down: the time saved
// without configuration must cover the time it ran without it.
func TestWorkerStopKeepsOfflineTime(t *testing.T) {
	if testing.Short() {
		t.Skip("starts worker processes")
	}
	id, err := cluster.NewIdentity(true)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := wg.GenerateKeyPair()
	snap := &core.Snapshot{Location: "loc", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"},
		FirewallBackend: "none", OfflineLimit: 3600,
		Peers: []core.SnapshotPeer{{ID: "aa", PublicKey: kp.Public, AllowedIPs: []string{"10.8.0.2/32"}}}}
	var down atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/join", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"location":"loc","name":"loc"}`))
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, `{"error":"down"}`, http.StatusInternalServerError)
			return
		}
		if r.URL.Query().Get("have") == snap.Hash() {
			time.Sleep(100 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"hash": snap.Hash(), "snapshot": snap})
	})
	mux.HandleFunc("POST /v1/status", func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, `{"error":"down"}`, http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = cluster.TLSConfig(id)
	ts.StartTLS()
	defer ts.Close()
	tok, err := cluster.EncodeToken(strings.TrimPrefix(ts.URL, "https://"), secure.RandomBytes(32), id.Cert)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	master, err := secure.LoadOrCreateMasterKey(filepath.Join(dir, "secret.key"), "")
	if err != nil {
		t.Fatal(err)
	}
	box, _ := secure.NewBox(master)
	read := func() (workerState, time.Time) {
		t.Helper()
		p := filepath.Join(dir, cluster.StateFile)
		b, err := os.ReadFile(p)
		if err != nil {
			return workerState{}, time.Time{}
		}
		fi, err := os.Stat(p)
		if err != nil {
			return workerState{}, time.Time{}
		}
		plain, err := box.Open(strings.TrimSpace(string(b)), "worker:state")
		if err != nil {
			return workerState{}, time.Time{} // being replaced
		}
		var s workerState
		if err := json.Unmarshal(plain, &s); err != nil {
			t.Fatal(err)
		}
		return s, fi.ModTime()
	}
	run := func(d time.Duration, started func()) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestWorkerProcess$", "-test.count=1")
		cmd.Env = append(os.Environ(), "WGSUI_TEST_WORKER_PROCESS=1", "WGSUI_TEST_WORKER_DIR="+dir, "WGSUI_TEST_WORKER_TOKEN="+tok)
		var logs strings.Builder
		cmd.Stderr = &logs
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if started != nil {
			started()
		}
		time.Sleep(d)
		_ = cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("worker process: %v\n%s", err, logs.String())
			}
		case <-time.After(20 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Fatalf("the worker process did not stop\n%s", logs.String())
		}
	}

	run(3*time.Second, nil) // joins and gets its configuration
	if st, _ := read(); st.Hash != snap.Hash() {
		t.Fatalf("the worker did not get its configuration: %+v", st)
	}
	down.Store(true)
	_, before := read()
	var atStart workerState
	run(4*time.Second, func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if s, mt := read(); mt.After(before) {
				atStart = s
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Error("the worker did not save its state at start")
	})
	end, _ := read()
	if offline := time.Now().Unix() - end.LastContact; end.OfflineFor < offline-2 || end.OfflineFor < atStart.OfflineFor {
		t.Fatalf("time without configuration saved at start %ds, after 4 s more and SIGTERM %ds, %ds since the last contact", atStart.OfflineFor, end.OfflineFor, offline)
	}
}
