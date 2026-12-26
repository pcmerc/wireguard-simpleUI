package core

import (
	"bytes"
	"log/slog"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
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

// What cannot be deleted, such as an audit log that may only grow, is named.
func TestPurgeFails(t *testing.T) {
	svc := mainService(t)
	if d := os.Getenv("WGSUI_TEST_DB_DRIVER"); d != "" && d != "sqlite" {
		t.Skip("breaks the database in a way of SQLite")
	}
	var log bytes.Buffer
	svc.Log = slog.New(slog.NewTextHandler(&log, nil))
	svc.purge(t.Context())
	if s := log.String(); strings.Contains(s, "deleting what is old failed") {
		t.Errorf("nothing failed: %s", s)
	}
	if err := svc.Store.AddAudit(t.Context(), &store.AuditEntry{Action: "old", At: time.Now().AddDate(-5, 0, 0).UnixNano()}); err != nil {
		t.Fatal(err)
	}
	storetest.Exec(t, svc.Store, "CREATE TRIGGER no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'append only'); END")
	svc.purge(t.Context())
	if s := log.String(); !strings.Contains(s, `what="audit log"`) || !strings.Contains(s, "append only") {
		t.Errorf("log %q", s)
	}
}

// Kept for some centuries is not deleted at once.
func TestPurgeLongRetention(t *testing.T) {
	ctx := t.Context()
	svc := mainService(t)
	st, err := svc.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, days := range []int{maxAuditRetention, 130000, 200000, 999999, 1 << 40} {
		st.AuditRetentionDays = days // stored by an earlier version
		if err := svc.SaveSettingsRaw(ctx, st); err != nil {
			t.Fatal(err)
		}
		svc.Audit(ctx, nil, "", "test", "", "")
		svc.purge(ctx)
		if _, n, err := svc.Store.ListAudit(ctx, store.AuditFilter{}, 1, 0); err != nil || n == 0 {
			t.Errorf("%d days: %d entries (%v)", days, n, err)
		}
	}
	if _, after, err := svc.UpdateSettings(ctx, func(s *Settings) error { s.AuditRetentionDays = 999999; return nil }); err != nil || after.AuditRetentionDays != maxAuditRetention {
		t.Errorf("saved %d days (%v)", after.AuditRetentionDays, err)
	}
}
