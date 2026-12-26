package web

import (
	"context"
	"testing"
	"time"
)

// A clock that is set back does not keep a full window: failed sign-ins are
// written again at once, not only when the clock is where it was.
func TestFailureLimitClockSetBack(t *testing.T) {
	f := &failureLimit{}
	now := time.Now()
	for range failuresPerSource {
		if ok, _ := f.allow(now, "login.failed", "192.0.2.1", ""); !ok {
			t.Fatal("refused too early")
		}
	}
	if ok, _ := f.allow(now, "login.failed", "192.0.2.1", ""); ok {
		t.Fatal("not limited")
	}
	ok, last := f.allow(now.Round(0).Add(-24*time.Hour), "login.failed", "192.0.2.1", "")
	if !ok || last == nil || last.dropped != 1 {
		t.Errorf("a day back: written %t, %+v", ok, last)
	}
}

// What is written at a stop has at least the least time, also when what the
// stop has is over or nearly.
func TestAtLeast(t *testing.T) {
	type key struct{}
	base := context.WithValue(context.Background(), key{}, "kept")
	over, cancel := context.WithCancel(base)
	cancel()
	short, cancel := context.WithTimeout(base, time.Millisecond)
	defer cancel()
	long, cancel := context.WithTimeout(base, time.Hour)
	defer cancel()
	for name, ctx := range map[string]context.Context{"over": over, "short": short, "long": long, "without an end": base} {
		got, stop := atLeast(ctx, time.Minute)
		dl, ok := got.Deadline()
		if got.Err() != nil || got.Value(key{}) != "kept" || ok && time.Until(dl) < 50*time.Second || ok == (name == "without an end") {
			t.Errorf("%s: ends at %v (%t), %v", name, dl, ok, got.Err())
		}
		if name == "long" && time.Until(dl) < 50*time.Minute {
			t.Errorf("a longer time was cut to %v", time.Until(dl))
		}
		stop()
	}
}
