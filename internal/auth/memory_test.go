package auth

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"time"
)

// Four passwords at a time take four times 64 MiB, and what those before them
// took does not come on top.
func TestMemoryOfPasswords(t *testing.T) {
	end := time.Now().Add(3 * time.Second)
	var wg sync.WaitGroup
	for range 2 * hashing {
		wg.Go(func() {
			for time.Now().Before(end) {
				_ = VerifyDummy(context.Background(), "wrong")
			}
		})
	}
	var most uint64
	for time.Now().Before(end) {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		most = max(most, ms.HeapAlloc)
		time.Sleep(10 * time.Millisecond)
	}
	wg.Wait()
	t.Logf("%d MiB", most>>20)
	if most > (2*hashing-1)*64<<20 {
		t.Errorf("%d MiB in use", most>>20)
	}
}
