package core

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// A bulk action asks may before each client, and leaves the clients it
// refuses as they are: one whose sender may no longer write stops there.
func TestBulkAsksBeforeEachClient(t *testing.T) {
	ctx := context.Background()
	var fail atomic.Bool
	svc := syncService(t, &fail)
	var cs []*store.Client
	for i := range 5 {
		c, err := svc.CreateClient(ctx, ClientInput{Name: fmt.Sprintf("c%d", i), Enabled: true, Keepalive: -1}, "")
		if err != nil {
			t.Fatal(err)
		}
		cs = append(cs, c)
	}
	// may allows the first two clients asked about, then nothing more.
	upTo := func(n int) func(*store.Client) bool {
		asked := 0
		return func(*store.Client) bool { asked++; return asked <= n }
	}
	state := func() (enabled, left int) {
		for _, c := range cs {
			got, err := svc.Store.GetClient(ctx, c.ID)
			if errors.Is(err, store.ErrNotFound) {
				continue
			} else if err != nil {
				t.Fatal(err)
			}
			left++
			if got.Enabled {
				enabled++
			}
		}
		return enabled, left
	}
	// The clients that changed are returned, in order.
	first := func(got []*store.Client, n int) bool {
		return slices.EqualFunc(got, cs[:n], func(a, b *store.Client) bool { return a.ID == b.ID })
	}
	if got, err := svc.SetClientsEnabled(ctx, cs, false, upTo(2)); !errors.Is(err, store.ErrChanged) || !first(got, 2) {
		t.Fatalf("disable: %d changed, %v", len(got), err)
	}
	if enabled, _ := state(); enabled != 3 {
		t.Fatalf("%d of 5 left enabled, want 3", enabled)
	}
	reload := func() {
		for i, c := range cs {
			got, err := svc.Store.GetClient(ctx, c.ID)
			if err != nil {
				t.Fatal(err)
			}
			cs[i] = got
		}
	}
	reload()
	if got, err := svc.SetClientsEnabled(ctx, cs, true, upTo(1)); !errors.Is(err, store.ErrChanged) || !first(got, 1) {
		t.Fatalf("enable: %d changed, %v", len(got), err)
	}
	if enabled, _ := state(); enabled != 4 {
		t.Fatalf("%d of 5 enabled, want 4", enabled)
	}
	reload()
	if got, err := svc.DeleteClients(ctx, cs, upTo(3)); !errors.Is(err, store.ErrChanged) || !first(got, 3) {
		t.Fatalf("delete: %d deleted, %v", len(got), err)
	}
	if _, left := state(); left != 2 {
		t.Fatalf("%d of 5 left, want 2", left)
	}
}
