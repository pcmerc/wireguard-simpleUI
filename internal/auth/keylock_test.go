package auth

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestKeyLock(t *testing.T) {
	var l KeyLock
	ctx := context.Background()
	var in, most atomic.Int64
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			release, ok := l.Lock(ctx, "a")
			if !ok {
				t.Error("not locked")
				return
			}
			most.Store(max(most.Load(), in.Add(1)))
			time.Sleep(time.Millisecond)
			in.Add(-1)
			release()
		})
	}
	wg.Wait()
	if most.Load() != 1 {
		t.Errorf("%d held it at the same time", most.Load())
	}

	a, _ := l.Lock(ctx, "a")
	b, ok := l.Lock(ctx, "b") // another key does not wait
	if !ok {
		t.Fatal("b is locked")
	}
	b()
	b() // again: nothing happens
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, ok := l.Lock(short, "a"); ok {
		t.Error("locked twice")
	}
	a()
	if release, ok := l.Lock(ctx, "a"); !ok {
		t.Error("still locked")
	} else {
		release()
	}
	if len(l.held) != 0 {
		t.Errorf("%d locks are kept", len(l.held))
	}
}
