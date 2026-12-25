package core

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// A service records that it uses the database until it shuts down.
func TestRunningRecord(t *testing.T) {
	ctx := context.Background()
	var fail atomic.Bool
	svc := syncService(t, &fail)
	if err := svc.markRunning(ctx); err != nil {
		t.Fatal(err)
	}
	if err := svc.markRunning(ctx); err != nil {
		t.Fatal(err)
	}
	all, err := svc.Store.Instances(ctx)
	if err != nil || len(all) != 1 || all[0].PID != os.Getpid() || all[0].At == 0 {
		t.Fatalf("records: %+v %v", all, err)
	}
	svc.Shutdown(ctx)
	_ = svc.markRunning(ctx) // a late tick after the shutdown
	if all, _ := svc.Store.Instances(ctx); len(all) != 0 {
		t.Fatalf("records after the shutdown: %+v", all)
	}
}

// A service that starts removes the records that killed ones of this host
// left, not those of other hosts or of processes that run.
func TestForgetStopped(t *testing.T) {
	ctx := context.Background()
	var fail atomic.Bool
	svc := syncService(t, &fail)
	host, space := Here()
	if host == "" || space == "" {
		t.Skip("no host name or no /proc")
	}
	now := time.Now().Unix()
	for _, in := range []*store.Instance{
		{ID: "a-gone", Host: host, PID: 1 << 22, Space: space, At: now},
		{ID: "a-same-ids", Host: host, PID: os.Getpid(), Space: space, At: now},
		{ID: "b-earlier-start", Host: host, PID: 1, Space: "earlier", At: now},
		{ID: "c-earlier-version", Host: host, PID: 1, At: now},
		{ID: "d-runs", Host: host, PID: os.Getppid(), Space: space, At: now},
		{ID: "e-elsewhere", Host: "vpn2", PID: 1 << 22, Space: "other", At: now},
		{ID: "f-clone", Host: host, PID: 1, Space: "other", At: now},
	} {
		if err := svc.Store.MarkRunning(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.markRunning(ctx); err != nil {
		t.Fatal(err)
	}
	check := func(step string, want ...string) {
		t.Helper()
		all, err := svc.Store.Instances(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var left []string
		for _, in := range all {
			if in.ID == svc.running.id {
				if in.Host != host || in.Space != space {
					t.Errorf("%s: %+v", step, in)
				}
				continue
			}
			left = append(left, in.ID)
		}
		slices.Sort(left)
		if !slices.Equal(left, want) {
			t.Errorf("%s: %v", step, left)
		}
	}
	check("at the start", "b-earlier-start", "c-earlier-version", "d-runs", "e-elsewhere", "f-clone")
	// One that runs on another host of the same name records again meanwhile,
	// and one that starts later is not looked at.
	for _, id := range []string{"f-clone", "g-later"} {
		if err := svc.Store.MarkRunning(ctx, &store.Instance{ID: id, Host: host, PID: 1, Space: "other", At: now + 60}); err != nil {
			t.Fatal(err)
		}
	}
	for range unclearTicks - 1 {
		if err := svc.markRunning(ctx); err != nil {
			t.Fatal(err)
		}
	}
	check("before", "b-earlier-start", "c-earlier-version", "d-runs", "e-elsewhere", "f-clone", "g-later")
	for range 3 {
		if err := svc.markRunning(ctx); err != nil {
			t.Fatal(err)
		}
	}
	check("after some intervals", "d-runs", "e-elsewhere", "f-clone", "g-later")
}

// RecordRunning records at once, and its stop function removes the record
// of a service that stops before Shutdown.
func TestRecordRunningStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var fail atomic.Bool
	svc := syncService(t, &fail)
	stop, err := svc.RecordRunning(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if all, err := svc.Store.Instances(ctx); err != nil || len(all) != 1 {
		t.Fatalf("records: %+v %v", all, err)
	}
	cancel()
	stop()
	if all, _ := svc.Store.Instances(context.Background()); len(all) != 0 {
		t.Fatalf("records after stop: %+v", all)
	}
}

// The first record is tried again until it is written: a service does not
// read the database before, and gives up only when it is stopped.
func TestFirstRecordRetried(t *testing.T) {
	var fail atomic.Bool
	svc := syncService(t, &fail)
	closed := storetest.Open(t)
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	svc.Store = closed
	var logs strings.Builder
	svc.Log = slog.New(slog.NewTextHandler(&syncWriter{w: &logs}, nil))
	defer func(d time.Duration) { firstRecordStuck = d }(firstRecordStuck)
	firstRecordStuck = 900 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	stop, err := svc.RecordRunning(ctx)
	if err == nil || stop != nil {
		t.Fatal("recorded without a database")
	}
	if waited := time.Since(t0); waited < time.Second {
		t.Fatalf("gave up after %s", waited)
	}
	// Tries that fail for long are logged as errors.
	out := logs.String()
	if !strings.Contains(out, "level=WARN") || !strings.Contains(out, "level=ERROR msg=\"the service cannot record") {
		t.Fatalf("logs:\n%s", out)
	}
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// A service that starts during a long restore waits for it, even past the
// database's lock wait timeout, and records only once the restore is done.
func TestFirstRecordWaitsForLongRestore(t *testing.T) {
	driver, dsn := os.Getenv("WGSUI_TEST_DB_DRIVER"), os.Getenv("WGSUI_TEST_DB_DSN")
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	var short string
	switch driver {
	case "mysql":
		short = dsn + sep + "innodb_lock_wait_timeout=1"
	case "postgres":
		short = dsn + sep + "options=-c%20lock_timeout%3D1000"
	default:
		t.Skip("SQLite: a service with the same database holds the data directory lock")
	}
	ctx := context.Background()
	var fail atomic.Bool
	svc := syncService(t, &fail)
	d, err := svc.Store.Export(ctx, store.ExportLimits{})
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.Open(ctx, driver, short, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	starting := &Service{Store: other, Log: svc.Log}

	started := make(chan struct{})
	restored := make(chan error, 1)
	var doneAt atomic.Int64
	go func() {
		err := svc.Store.Import(ctx, d, func(all []*store.Instance) error {
			close(started)
			time.Sleep(3 * time.Second) // a large restore
			if len(all) > 0 {
				return errors.New("a service runs")
			}
			doneAt.Store(time.Now().UnixNano()) // before it releases the lock
			return nil
		})
		restored <- err
	}()
	<-started
	stop, err := starting.RecordRunning(ctx)
	recordedAt := time.Now().UnixNano()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if err := <-restored; err != nil {
		t.Fatalf("restore: %v", err)
	}
	if recordedAt < doneAt.Load() {
		t.Fatal("recorded before the restore was done")
	}
	if all, err := svc.Store.Instances(ctx); err != nil || len(all) != 1 {
		t.Fatalf("records after the restore: %d (%v)", len(all), err)
	}
}
