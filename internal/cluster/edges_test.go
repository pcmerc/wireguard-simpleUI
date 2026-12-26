package cluster

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
)

// A worker that starts knows how long it was without its configuration: by
// the boot clock within the same boot, by the time saved ahead after a
// reboot, also when that boot has run longer than the one before had.
func TestStartCountsTimeWithoutMain(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct {
		st     workerState
		boot   string
		want   time.Duration
		served bool
	}{
		"same boot":          {workerState{BootID: "a", BootTime: int64(time.Hour), OfflineAt: int64(time.Minute), OfflineFor: 7200}, "a", 11 * time.Minute, true},
		"same boot, too old": {workerState{BootID: "a", BootTime: int64(time.Minute), OfflineAt: int64(time.Minute)}, "a", 70 * time.Minute, false},
		"rebooted":           {workerState{BootID: "b", BootTime: int64(time.Hour), OfflineAt: int64(time.Minute), OfflineFor: 7200}, "a", 2 * time.Hour, false},
		"not known":          {workerState{BootID: "a", BootTime: int64(time.Hour), OfflineAt: -1}, "a", 0, false},
	} {
		w := newWorker(t, t.TempDir(), newBox(t), "")
		boot := &fakeBoot{id: c.boot}
		boot.Add(70 * time.Minute)
		w.now, w.mono, w.boot = (&testClock{now: now}).Now, (&monoClock{}).Now, boot.read
		c.st.LastContact, c.st.Snapshot = now.Unix(), &core.Snapshot{OfflineLimit: 3600}
		w.st = &c.st
		w.startOffline()
		if _, serving := w.desired(); serving != c.served || w.offlineTime().Round(time.Minute) != c.want {
			t.Errorf("%s: %s without, serves %v", name, w.offlineTime(), serving)
		}
	}
}

// A configuration without an offline limit does not let a worker go on for
// ever: a day counts.
func TestNoOfflineLimitIsADay(t *testing.T) {
	clock := &testClock{now: time.Now()}
	w := newWorker(t, t.TempDir(), newBox(t), "")
	w.now = clock.Now
	w.st = &workerState{LastContact: clock.Now().Unix(), Snapshot: &core.Snapshot{}}
	for _, c := range []struct {
		add  time.Duration
		want bool
	}{{23 * time.Hour, true}, {2 * time.Hour, false}} {
		clock.Add(c.add)
		if _, serving := w.desired(); serving != c.want {
			t.Errorf("after %s more: %v", c.add, serving)
		}
	}
}

// An answer that is no configuration changes nothing, and is no contact with
// the main server.
func TestConfigAnswerThatIsNone(t *testing.T) {
	f := newFakeMain(t)
	w := newWorker(t, t.TempDir(), newBox(t), f.token(t))
	start(t, w)
	eventually(t, "serves the peer", func() bool { return slices.Equal(peersOf(t, w.Device), []string{f.peer}) })
	f.phase.Store(phaseDown)
	time.Sleep(100 * time.Millisecond)
	noHash, err := json.Marshal(configResponse{Snapshot: f.snapshot(true)})
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"", "{", "{}", `{"hash":"x"}`, `{"hash":"x","snapshot":null}`, string(noHash)} {
		w.mu.Lock()
		hash, snap, at := w.st.Hash, w.st.Snapshot, w.st.LastContact
		w.mu.Unlock()
		if w.handleConfig(context.Background(), answer{code: http.StatusOK, body: []byte(body)}, w.stampNow()) {
			t.Errorf("%q: taken", body)
		}
		w.mu.Lock()
		if w.st.Hash != hash || w.st.Snapshot != snap || w.st.LastContact != at {
			t.Errorf("%q: changed the state", body)
		}
		w.mu.Unlock()
		if got := peersOf(t, w.Device); !slices.Equal(got, []string{f.peer}) {
			t.Errorf("%q: %v", body, got)
		}
	}
}

// An answer that is too large, or breaks off, is an error, not its beginning.
func TestAnswerCutOff(t *testing.T) {
	for name, body := range map[string]io.Reader{
		"too large":  strings.NewReader(`{"error":"x"}` + strings.Repeat(" ", maxErrorBody)),
		"breaks off": io.MultiReader(strings.NewReader(`{"error":"x"}`), iotest.ErrReader(io.ErrUnexpectedEOF)),
	} {
		a := readAnswer(&http.Response{StatusCode: http.StatusForbidden, Status: "403 Forbidden", Body: io.NopCloser(body)})
		if a.err == nil || a.errorText() != "403 Forbidden" {
			t.Errorf("%s: %v %q", name, a.err, a.errorText())
		}
	}
}
