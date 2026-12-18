package core

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
)

// A service records that it uses the database until it shuts down.
func TestRunningRecord(t *testing.T) {
	ctx := context.Background()
	var fail atomic.Bool
	svc := syncService(t, &fail)
	svc.markRunning(ctx)
	svc.markRunning(ctx)
	all, err := svc.Store.Instances(ctx)
	if err != nil || len(all) != 1 || all[0].PID != os.Getpid() || all[0].At == 0 {
		t.Fatalf("records: %+v %v", all, err)
	}
	svc.Shutdown(ctx)
	svc.markRunning(ctx) // a late tick after the shutdown
	if all, _ := svc.Store.Instances(ctx); len(all) != 0 {
		t.Fatalf("records after the shutdown: %+v", all)
	}
}

// RecordRunning records at once, and its stop function removes the record
// of a service that stops before Shutdown.
func TestRecordRunningStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var fail atomic.Bool
	svc := syncService(t, &fail)
	stop := svc.RecordRunning(ctx)
	if all, err := svc.Store.Instances(ctx); err != nil || len(all) != 1 {
		t.Fatalf("records: %+v %v", all, err)
	}
	cancel()
	stop()
	if all, _ := svc.Store.Instances(context.Background()); len(all) != 0 {
		t.Fatalf("records after stop: %+v", all)
	}
}
