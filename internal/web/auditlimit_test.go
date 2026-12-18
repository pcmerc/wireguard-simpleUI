package web

import (
	"testing"
	"time"
)

func TestFailureLimit(t *testing.T) {
	var f failureLimit
	t0 := time.Unix(1_000_000, 0)
	allowed := 0
	for range 10 {
		if ok, _, _ := f.allow(t0, "login.failed", "a"); ok {
			allowed++
		}
	}
	if allowed != failuresPerSource {
		t.Fatalf("one source: %d allowed", allowed)
	}
	// Another action of the same source has its own allowance.
	if ok, _, _ := f.allow(t0, "login.rate_limited", "a"); !ok {
		t.Fatal("another action refused")
	}
	// Many sources share the total.
	for i := range 100 {
		if ok, _, _ := f.allow(t0, "login.failed", string(rune('b'+i))); ok {
			allowed++
		}
	}
	if allowed+1 != failuresPerWindow {
		t.Fatalf("total: %d allowed", allowed+1)
	}
	// The next window starts afresh and reports what the last one left out.
	ok, dropped, since := f.allow(t0.Add(failureWindow), "login.failed", "a")
	if !ok || dropped != 10-failuresPerSource+100-(failuresPerWindow-failuresPerSource-1) || !since.Equal(t0) {
		t.Fatalf("next window: ok=%v dropped=%d since=%v", ok, dropped, since)
	}
	if _, dropped, _ := f.allow(t0.Add(failureWindow), "login.failed", "b"); dropped != 0 {
		t.Fatalf("reported twice: %d", dropped)
	}
	// A clock that goes back starts a new window too.
	if ok, _, _ := f.allow(t0, "login.failed", "a"); !ok {
		t.Fatal("clock went back: refused")
	}
}
