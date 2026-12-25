package core

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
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

// unclearTicks is after how many of its intervals a service removes the
// records of others under its host's name that did not change meanwhile.
const unclearTicks = 3

type runningState struct {
	mu      sync.Mutex
	id      string
	stopped bool
	unclear map[string]int64 // records at the start, and when they were written
	ticks   int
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
	host, space := Here()
	if r.id == "" {
		r.id = secure.RandomID()
		r.unclear = svc.forgetStopped(ctx, host, space)
		if err := svc.Store.PurgeInstances(ctx, now.Add(-runningStale).Unix()); err != nil {
			svc.Log.Warn("removing old records of stopped services failed", "err", err)
		}
	}
	if r.unclear != nil {
		if r.ticks++; r.ticks > unclearTicks {
			svc.forgetUnchanged(ctx, r.unclear)
			r.unclear = nil
		}
	}
	return svc.Store.MarkRunning(ctx, &store.Instance{ID: r.id, Host: host, PID: os.Getpid(), Space: space, At: now.Unix()})
}

// Here returns the name of this host, and what tells its process ids apart
// from those of another host of the same name, of an earlier start, and of
// other containers: the ids of the start and of the process id namespace.
func Here() (host, space string) {
	host, _ = os.Hostname()
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return host, ""
	}
	ns, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		return host, ""
	}
	return host, strings.TrimSpace(string(boot)) + " " + ns
}

// Stopped reports whether in, a record that this process did not write, is
// certainly the one of a process that no longer runs: one of this host, since
// it started, that is gone. One with the id of this process is gone too: a
// container that starts again often gives the same ids.
func Stopped(in *store.Instance) bool {
	host, space := Here()
	return host != "" && in.Host == host && space != "" && in.Space == space && in.PID > 0 && (in.PID == os.Getpid() || !processRuns(in.PID))
}

// processRuns reports whether a process of this host runs.
func processRuns(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// forgetStopped removes the records that earlier processes of this host left
// when they were killed. It returns the others under this host's name, by when
// they were written: of an earlier start of the host, or of a server that runs
// on another host of the same name.
func (svc *Service) forgetStopped(ctx context.Context, host, space string) map[string]int64 {
	all, err := svc.Store.Instances(ctx)
	if err != nil || host == "" {
		return nil // the record that is written next tells whether the database can be used
	}
	unclear := map[string]int64{}
	for _, in := range all {
		if in.Host != host {
			continue
		}
		if Stopped(in) {
			if err := svc.Store.MarkStopped(ctx, in.ID); err != nil {
				svc.Log.Warn("removing the record of an earlier start failed", "err", err)
			}
		} else if in.Space != space {
			unclear[in.ID] = in.At
		}
	}
	return unclear
}

// forgetUnchanged removes those of the records that are as they were: who
// runs writes its own again every RunningInterval.
func (svc *Service) forgetUnchanged(ctx context.Context, unclear map[string]int64) {
	all, err := svc.Store.Instances(ctx)
	if err != nil {
		return // they are removed after runningStale
	}
	for _, in := range all {
		if at, ok := unclear[in.ID]; !ok || at != in.At {
			continue
		}
		if err := svc.Store.MarkStopped(ctx, in.ID); err != nil {
			svc.Log.Warn("removing the record of an earlier start failed", "err", err)
		}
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
