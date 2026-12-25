package core

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// With a clock that is ahead for a moment, everything would be old.
func TestPurgeChecksClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		svc := mainService(t)
		count := func() (n int) {
			t.Helper()
			_, n, err := svc.Store.ListAudit(ctx, store.AuditFilter{}, 1, 0)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
		svc.Audit(ctx, nil, "", "test", "", "")
		svc.purge(ctx)
		was := count()
		start := svc.purgeFrom
		svc.purgeFrom = start.AddDate(10, 0, 0) // as if the time of day jumped, but not the time that passes
		time.Sleep(10 * 365 * 24 * time.Hour)
		svc.purge(ctx)
		if n := count(); n != was {
			t.Errorf("%d entries, there were %d", n, was)
		}
		time.Sleep(time.Hour) // it stays so
		if svc.purge(ctx); count() >= was {
			t.Error("nothing is deleted any more")
		}
	})
}
