package store_test

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// Settings that belong together are stored by one server only, also when
// several start at the same moment.
func TestAddSettings(t *testing.T) {
	ctx := context.Background()
	s := storetest.Open(t)
	for round := range 5 {
		a, b := fmt.Sprint("a", round), fmt.Sprint("b", round)
		var firsts [6]bool
		var wg sync.WaitGroup
		for i := range firsts {
			wg.Go(func() {
				var err error
				if firsts[i], err = s.AddSettings(ctx, map[string]string{a: fmt.Sprint(i), b: fmt.Sprint(i)}, a, b); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		n, who := 0, ""
		for i, first := range firsts {
			if first {
				n, who = n+1, fmt.Sprint(i)
			}
		}
		x, _, err := s.GetSetting(ctx, a)
		y, _, err2 := s.GetSetting(ctx, b)
		if err != nil || err2 != nil || n != 1 || x != who || y != who {
			t.Errorf("%d were first, the last %s; stored %q and %q (%v, %v)", n, who, x, y, err, err2)
		}
	}
	// With one of them there, none is stored; unless that does not matter.
	if first, err := s.AddSettings(ctx, map[string]string{"a0": "x", "c": "x"}, "c", "a0"); first || err != nil {
		t.Error(first, err)
	}
	if _, ok, err := s.GetSetting(ctx, "c"); ok || err != nil {
		t.Error(ok, err)
	}
	if first, err := s.AddSettings(ctx, map[string]string{"a0": "x", "c": "x"}, "c"); !first || err != nil {
		t.Error(first, err)
	}
	if v, _, err := s.GetSetting(ctx, "a0"); v != "x" || err != nil {
		t.Error(v, err)
	}
}

// Every change is told apart from the one before, also when several servers
// store one at the same moment.
func TestNoteChange(t *testing.T) {
	ctx := context.Background()
	s := storetest.Open(t)
	last, err := s.LastChange(ctx)
	if err != nil || last != "" {
		t.Fatalf("%q, %v", last, err)
	}
	for range 3 {
		var wg sync.WaitGroup
		for range 6 {
			wg.Go(func() {
				if err := s.NoteChange(ctx); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		now, err := s.LastChange(ctx)
		if err != nil || now == last || now == "" {
			t.Errorf("%q after %q, %v", now, last, err)
		}
		last = now
	}
}
