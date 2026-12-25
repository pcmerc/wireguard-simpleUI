package cluster

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// What a client moved until the worker removed it is reported until the main
// server has taken it, and then no more.
func TestRemovedPeersReported(t *testing.T) {
	f := newFakeMain(t)
	w := newWorker(t, t.TempDir(), newBox(t), f.token(t))
	start(t, w)
	eventually(t, "serves", func() bool { return slices.Equal(peersOf(t, w.Device), []string{f.peer}) })
	removed := func() []removedStat {
		if r := f.reported.Load(); r != nil {
			return r.Removed
		}
		return nil
	}
	eventually(t, "reported", func() bool { r := f.reported.Load(); return r != nil && len(r.Peers) == 1 && r.Run != "" })
	if r := f.reported.Load(); len(r.Removed) != 0 || r.Peers[0].Added == 0 {
		t.Fatalf("reported %+v", r)
	}
	run := f.reported.Load().Run

	f.phase.Store(phaseDown)
	if err := w.Device.RemovePeers(context.Background(), []string{f.peer}); err != nil {
		t.Fatal(err)
	}
	eventually(t, "reported as removed", func() bool { return len(removed()) == 1 })
	f.reported.Store(nil)
	eventually(t, "reported again", func() bool {
		r := removed()
		return len(r) == 1 && r[0].PublicKey == f.peer && r[0].N == 1 && r[0].Added > 0
	})
	if got := f.reported.Load().Run; got != run {
		t.Errorf("run %q, then %q", run, got)
	}
	f.phase.Store(phaseNoConfig)
	eventually(t, "taken", func() bool {
		f.reported.Store(nil)
		eventually(t, "a report", func() bool { return f.reported.Load() != nil })
		return len(removed()) == 0
	})
}

// A worker that is told that there were later reports of its run, as when its
// host was set back, goes on as another one.
func TestLaterReports(t *testing.T) {
	f := newFakeMain(t)
	w := newWorker(t, t.TempDir(), newBox(t), f.token(t))
	start(t, w)
	eventually(t, "reported", func() bool { return f.reported.Load() != nil })
	run := f.reported.Load().Run
	f.late.Store(&run)
	eventually(t, "another run", func() bool { return f.reported.Load().Run != run })
	if r := f.reported.Load(); r.Seq < 1 || r.Seq > 5 {
		t.Errorf("began with report %d", r.Seq)
	}
	next := f.reported.Load().Run
	eventually(t, "goes on", func() bool { r := f.reported.Load(); return r.Run == next && r.Seq > 2 })
}

// The main server reads no more removed peers than it takes, and leaves out
// those that say nothing.
func TestReadRemoved(t *testing.T) {
	b, err := json.Marshal(removedStat{peerStat{PublicKey: statusKey, Rx: 3, Tx: 7}, 5})
	if err != nil {
		t.Fatal(err)
	}
	req, err := readStatus(strings.NewReader(`{"run":"r","removed":[`+string(b)+`,{"n":6},`+strings.Replace(string(b), ":3", ":-3", 1)+`]}`), 4)
	if err != nil || req.Run != "r" || len(req.Removed) != 1 || req.Removed[0].N != 5 || req.Removed[0].Rx != 3 || !wg.ValidKey(req.Removed[0].PublicKey) {
		t.Fatalf("%+v %v", req, err)
	}
	req, err = readStatus(strings.NewReader(`{"removed":[`+strings.Repeat(string(b)+",", 5000)+string(b)+`],"version":"1.2.3"}`), 4)
	if err != nil || len(req.Removed) != 1<<12 || req.Version != "1.2.3" {
		t.Fatalf("%d removed peers, %v", len(req.Removed), err)
	}
}

// Times are by the clock of the main server, and what was removed is told
// apart from what is there.
func TestStatusReport(t *testing.T) {
	now := time.Unix(2_000_000_000, 0)
	p := peerStat{PublicKey: statusKey, Rx: 3, Tx: 7, Handshake: 1000, Added: 900, Endpoint: "[::ffff:192.0.2.1]:7"}
	req := &statusRequest{Run: "r", Seq: 9, Time: 1100, Version: "1.2.3", Peers: []peerStat{{PublicKey: statusKey, Rx: 1}}, Removed: []removedStat{{p, 5}}}
	rep := req.report(now)
	want := core.RemovedPeer{N: 5, PeerStat: wg.PeerStat{PublicKey: statusKey, RxBytes: 3, TxBytes: 7, Endpoint: "192.0.2.1:7",
		LatestHandshake: now.Add(-100 * time.Second), Added: now.Add(-200 * time.Second), AddedThere: 900}}
	if rep.Run != "r" || rep.Seq != 9 || rep.Version != "1.2.3" || len(rep.Peers) != 1 || rep.Peers[0].RxBytes != 1 || !rep.Peers[0].Added.IsZero() || len(rep.Removed) != 1 || !reflect.DeepEqual(rep.Removed[0], want) {
		t.Errorf("%+v", rep)
	}
}
