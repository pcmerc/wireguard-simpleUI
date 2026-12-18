package core

import (
	"context"
	"os"
	"sync"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// RunningInterval is how often a service records in the database that it
// runs. A restore refuses to replace the data of a database that a service
// recorded it uses within the last few intervals.
const RunningInterval = time.Minute

// runningStale is when the record of a service that stopped without
// removing it is removed.
const runningStale = 24 * time.Hour

type runningState struct {
	mu      sync.Mutex
	id      string
	stopped bool
}

// RecordRunning records in the database that this service uses it: now,
// before the service reads anything else from it, and then every
// RunningInterval in its own goroutine until ctx ends or Shutdown. The first
// record waits for a restore in progress, so the service reads the restored
// data. The returned function removes the record, for a service that stops
// before Shutdown.
func (svc *Service) RecordRunning(ctx context.Context) (stop func()) {
	svc.markRunning(ctx)
	go func() {
		t := time.NewTicker(RunningInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				svc.markRunning(ctx)
			}
		}
	}()
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		svc.markStopped(ctx)
	}
}

// markRunning records that this service uses the database.
func (svc *Service) markRunning(ctx context.Context) {
	r := &svc.running
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return
	}
	now := time.Now()
	if r.id == "" {
		r.id = secure.RandomID()
		if err := svc.Store.PurgeInstances(ctx, now.Add(-runningStale).Unix()); err != nil {
			svc.Log.Warn("removing old records of stopped services failed", "err", err)
		}
	}
	host, _ := os.Hostname()
	if err := svc.Store.MarkRunning(ctx, &store.Instance{ID: r.id, Host: host, PID: os.Getpid(), At: now.Unix()}); err != nil {
		svc.Log.Warn("recording that the service runs failed; a restore cannot tell", "err", err)
	}
}

// markStopped removes the record of this service; it records no more.
func (svc *Service) markStopped(ctx context.Context) {
	r := &svc.running
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
	if r.id == "" {
		return
	}
	if err := svc.Store.MarkStopped(ctx, r.id); err != nil {
		svc.Log.Warn("removing the record that the service runs failed", "err", err)
	}
}
