package wg

import (
	"context"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeTools puts scripts named wg and ip first on PATH. wg prints peers
// for "show <if> peers" and records "set" calls; ip answers "link show"
// as missing when missing is set.
func fakeTools(t *testing.T, peers []string, missing bool) (calls string) {
	t.Helper()
	dir := t.TempDir()
	calls = filepath.Join(dir, "calls")
	wgScript := "#!/bin/sh\necho \"$@\" >> " + calls + "\n"
	if missing {
		wgScript += "echo 'Unable to access interface: No such device' >&2\nexit 1\n"
	} else {
		wgScript += "if [ \"$3\" = peers ]; then printf '" + strings.Join(peers, "\\n") + "\\n'; fi\n"
	}
	ipScript := "#!/bin/sh\n"
	if missing {
		ipScript += "echo 'Device \"wg0\" does not exist.' >&2\nexit 1\n"
	}
	for name, body := range map[string]string{"wg": wgScript, "ip": ipScript} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	return calls
}

func TestClearPeersUnmanaged(t *testing.T) {
	a, b := testPublicKey(t), testPublicKey(t)
	calls := fakeTools(t, []string{a, b}, false)
	d, err := NewDevice("wireguard", "wg0", t.TempDir(), false, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.ClearPeers(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(calls)
	for _, k := range []string{a, b} {
		if !strings.Contains(string(got), " peer "+k+" remove") {
			t.Errorf("peer %s not removed; calls:\n%s", k, got)
		}
	}
	if n := strings.Count(string(got), "set wg0"); n != 1 {
		t.Errorf("%d calls", n)
	}
}

func TestRemovePeers(t *testing.T) {
	a, b := testPublicKey(t), testPublicKey(t)
	calls := fakeTools(t, nil, false)
	d, err := newDevice("wireguard", "wg0", filepath.Join(t.TempDir(), "missing", "run"), false, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.RemovePeers(context.Background(), []string{a}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(calls)
	if string(got) != "set wg0 peer "+a+" remove\n" {
		t.Fatalf("calls:\n%s", got)
	}
	if err := d.RemovePeers(context.Background(), []string{b, "-x"}); err == nil {
		t.Fatal("an invalid key was passed to wg")
	}
}

func TestClearPeersNoInterface(t *testing.T) {
	fakeTools(t, nil, true)
	d, _ := NewDevice("wireguard", "wg0", t.TempDir(), true, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := d.ClearPeers(context.Background()); err != nil {
		t.Fatalf("an interface that does not exist: %v", err)
	}
}

// fakeInterfaces has the interfaces wg0 and wg1 with the key own, wg5 with the
// key foreign, and wg2 without one, each with peer.
func fakeInterfaces(t *testing.T, own, foreign, peer string) (calls string) {
	t.Helper()
	calls = fakeTools(t, []string{peer}, false)
	dir := filepath.Dir(calls)
	script := "#!/bin/sh\necho \"wg $@\" >> " + calls + "\nif [ \"$2\" = all ]; then printf 'wg0\\t" + own + "\\nwg5\\t" + foreign + "\\nwg1\\t" + own + "\\nwg2\\t(none)\\n'; fi\n" +
		"if [ \"$3\" = peers ]; then echo '" + peer + "'; fi\n"
	for name, body := range map[string]string{"wg": script, "ip": "#!/bin/sh\necho \"ip $@\" >> " + calls + "\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return calls
}

// The interface that an earlier run left up under another name goes, and
// no other does.
func TestRemoveOthers(t *testing.T) {
	own, foreign, peer := testPublicKey(t), testPublicKey(t), testPublicKey(t)
	for _, manage := range []bool{true, false} {
		calls := fakeInterfaces(t, own, foreign, peer)
		d, err := NewDevice("wireguard", "wg1", t.TempDir(), manage, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		names, err := d.RemoveOthers(context.Background(), own)
		if err != nil || !slices.Equal(names, []string{"wg0"}) {
			t.Fatalf("removed %v, %v", names, err)
		}
		got, _ := os.ReadFile(calls)
		want := "wg show all public-key\nip link del dev wg0\n"
		if !manage {
			want = "wg show all public-key\nwg show wg0 peers\nwg set wg0 peer " + peer + " remove\n"
		}
		if string(got) != want {
			t.Errorf("managed %t, calls:\n%s", manage, got)
		}
	}
	fakeTools(t, nil, true)
	d, _ := NewDevice("wireguard", "wg1", t.TempDir(), true, slog.New(slog.DiscardHandler))
	if _, err := d.RemoveOthers(context.Background(), own); err == nil {
		t.Error("a failure to look is not reported")
	}
}

func testPublicKey(t *testing.T) string {
	t.Helper()
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return kp.Public
}

func TestAddBytes(t *testing.T) {
	const most = math.MaxInt64
	for _, x := range [][3]int64{{1, 2, 3}, {0, 0, 0}, {most, 1, most}, {1, most, most}, {most, most, most}, {most - 1, 1, most}, {-5, 3, 3}, {3, -5, 3}, {math.MinInt64, math.MinInt64, 0}} {
		if got := AddBytes(x[0], x[1]); got != x[2] {
			t.Errorf("AddBytes(%d, %d) = %d, want %d", x[0], x[1], got, x[2])
		}
	}
}

// An interface of a userspace implementation is removed only when the tool
// says that it cannot read it, never when it could before.
func TestUnreadableInterface(t *testing.T) {
	const refuses, killed = "echo 'Protocol not supported' >&2; exit 1", "kill -9 $$"
	for name, tt := range map[string]struct {
		read bool // before
		fail string
		gone bool
	}{
		"of another implementation": {false, refuses, true},
		"tool killed":               {false, killed, false},
		"read before":               {true, refuses, false},
		"read before, tool killed":  {true, killed, false},
	} {
		calls := fakeTools(t, nil, false)
		dir := filepath.Dir(calls)
		tool := func(name, body string) {
			t.Helper()
			if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		key := testPublicKey(t)
		tool("wg", "echo "+key)
		tool("ip", `echo "$@" >> `+calls+`
echo '7: wg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 state UNKNOWN'
echo '    tun type tun pi off vnet_hdr on persist off'
echo '    alias `+ownerMark+`'`)
		dev, err := newDevice("wireguard", "wg0", t.TempDir(), true, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		d := dev.(*cliDevice)
		d.served.held, d.host.held = true, true
		if tt.read {
			if at, err := d.Check(context.Background(), key); at != Present || err != nil {
				t.Fatalf("%s: %d %v", name, at, err)
			}
		}
		tool("wg", tt.fail)
		at, err := d.Check(context.Background(), key)
		got, _ := os.ReadFile(calls)
		if gone := strings.Contains(string(got), "link del"); gone != tt.gone || gone == (err != nil) || (at == Absent) != gone {
			t.Errorf("%s: removed %v, %d %v", name, gone, at, err)
		}
	}
}
