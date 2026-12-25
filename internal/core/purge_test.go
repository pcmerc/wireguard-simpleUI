package core

import (
	"strings"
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

// Characters that make a name look like another are left out, and names that
// look like nothing are refused.
func TestCleanTextHidden(t *testing.T) {
	for text, want := range map[string]string{
		"": "", "Jo's Laptop": "Jo's Laptop", "ноутбук": "ноутбук", "می\u200cخواهم": "می\u200cخواهم", "👩‍💻": "👩‍💻", "❤️": "❤️", "한글": "한글", "a\u3164b": "a\u3164b",
		"phone\u202egpj.exe": "phonegpj.exe", " ad\u200bmin ": "admin", "soft\u00adhyphen": "softhyphen", "x\u2028y": "xy", "\ufeff x": "x", "\u202bمبيعات\u200f": "مبيعات", "\u200b": "",
		"a\tb": "-", "\u3164": "-", "\u2800 \u115f": "-", "\u200d": "-", "a\u009bb": "-", "a\xff": "-", strings.Repeat("a", 64) + "\u200b": strings.Repeat("a", 64), strings.Repeat("a", 65): "-",
	} {
		got, ok := CleanText(text, 64)
		if !ok {
			got = "-"
		}
		if got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}
