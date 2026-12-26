package cluster

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// What a worker gets that waits for a change, when the change is that it is
// not the location's worker any more; and when the look-up fails.
func TestWaitingWorkerReplaced(t *testing.T) {
	ctx := context.Background()
	for _, what := range []string{"deleted", "another worker", "unreadable", "a client"} {
		t.Run(what, func(t *testing.T) {
			m := newMain(t)
			m.srv.LongPoll = 6 * time.Second
			l := m.location(t, "fra")
			client := joinedClient(t, m, m.token(t, l))
			get := func(have string) (int, configResponse, time.Duration) {
				at := time.Now()
				resp, err := client.Get("https://" + m.addr + pathConfig + "?lists=1&have=" + have)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				var cr configResponse
				_ = json.NewDecoder(resp.Body).Decode(&cr)
				return resp.StatusCode, cr, time.Since(at)
			}
			code, cr, _ := get("")
			if code != http.StatusOK {
				t.Fatal(code)
			}
			if what == "unreadable" {
				t.Cleanup(func() { storetest.Exec(t, m.svc.Store, "ALTER TABLE away RENAME TO locations") })
			}
			go func() {
				time.Sleep(300 * time.Millisecond)
				switch what {
				case "deleted":
					cur, _ := m.svc.Store.GetLocation(ctx, l.ID)
					if err := m.svc.DeleteLocation(ctx, cur); err != nil {
						t.Error(err)
					}
				case "another worker":
					cur, _ := m.svc.Store.GetLocation(ctx, l.ID)
					joinedClient(t, m, m.token(t, cur))
				case "unreadable":
					storetest.Exec(t, m.svc.Store, "ALTER TABLE locations RENAME TO away")
					_ = m.svc.Sync(ctx)
				case "a client":
					m.client(t, "phone")
				}
			}()
			code, next, took := get(cr.Hash)
			want := map[string]int{"deleted": 401, "another worker": 401, "unreadable": 500, "a client": 200}[what]
			if code != want || (next.Snapshot != nil) != (want == 200) {
				t.Errorf("%d, want %d", code, want)
			}
			if want == 401 && took > 3*time.Second {
				t.Errorf("only after %s", took)
			}
			if want == 401 {
				if code, next, _ := get(""); code != 401 || next.Snapshot != nil {
					t.Errorf("then %d", code)
				}
			}
		})
	}
}
