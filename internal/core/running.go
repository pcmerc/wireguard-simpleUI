package core

import (
	"context"
	"fmt"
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
// data: it is tried again until it is written, also after the database gave
// up waiting for the restore's lock, and RecordRunning returns an error only
// when ctx ends first. The returned function removes the record, for a
// service that stops before Shutdown.
func (svc *Service) RecordRunning(ctx context.Context) (stop func(), err error) {
	if err := svc.firstRecord(ctx); err != nil {
		return nil, err
	}
	go func() {
		t := time.NewTicker(RunningInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := svc.markRunning(ctx); err != nil {
					svc.Log.Warn("recording that the service runs failed; a restore cannot tell", "err", err)
				}
			}
		}
	}()
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		svc.markStopped(ctx)
	}, nil
}

// firstRecordRetry is the longest wait between tries of the first record,
// and firstRecordStuck how long they fail before each failure is logged as
// an error: a restore takes seconds, so by then the database most likely
// refuses the write for good (read-only, or a privilege taken away).
var (
	firstRecordRetry = 30 * time.Second
	firstRecordStuck = 2 * time.Minute
)

func (svc *Service) firstRecord(ctx context.Context) error {
	wait := time.Second
	start := time.Now()
	for {
		err := svc.markRunning(ctx)
		if err == nil {
			return nil
		}
		if d := time.Since(start); d >= firstRecordStuck {
			svc.Log.Error("the service cannot record in the database that it runs, and does not start until it can; check that the database accepts writes from this account",
				"err", err, "failing_for", d.Round(time.Second), "retry_in", wait)
		} else {
			svc.Log.Warn("recording that the service runs failed; trying again before reading the database (a restore may be in progress)",
				"err", err, "retry_in", wait)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("core: recording that the service runs: %w", err)
		case <-time.After(wait):
		}
		wait = min(2*wait, firstRecordRetry)
	}
}

// markRunning records that this service uses the database.
func (svc *Service) markRunning(ctx context.Context) error {
	r := &svc.running
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped {
		return nil
	}
	now := time.Now()
	if r.id == "" {
		r.id = secure.RandomID()
		if err := svc.Store.PurgeInstances(ctx, now.Add(-runningStale).Unix()); err != nil {
			svc.Log.Warn("removing old records of stopped services failed", "err", err)
		}
	}
	host, _ := os.Hostname()
	return svc.Store.MarkRunning(ctx, &store.Instance{ID: r.id, Host: host, PID: os.Getpid(), At: now.Unix()})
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
