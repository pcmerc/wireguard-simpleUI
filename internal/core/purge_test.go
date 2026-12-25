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

// Names that look like others, or like nothing, are refused.
func TestCleanTextHidden(t *testing.T) {
	for text, ok := range map[string]bool{
		"": true, "Jo's Laptop": true, "ноутбук": true, "می\u200cخواهم": true, "👩‍💻": true, "❤️": true, "한글": true, "a\u3164b": true,
		"a\tb": false, "phone\u202egpj.exe": false, "ad\u200bmin": false, "soft\u00adhyphen": false, "x\u2028y": false, "\ufeffx": false,
		"\u3164": false, "\u2800 \u115f": false, "\u200d": false, "a\u009bb": false,
	} {
		if _, got := CleanText(text, 64); got != ok {
			t.Errorf("%q: %v", text, got)
		}
	}
}
