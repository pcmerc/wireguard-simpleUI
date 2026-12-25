package wg

import (
	"context"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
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

// A process that was killed during a Sync leaves the file with the server's
// private key: the next one removes it.
func TestSyncRemovesKeyFiles(t *testing.T) {
	fakeTools(t, nil, false)
	dir := t.TempDir()
	left := filepath.Join(dir, "wg-123.conf")
	if err := os.WriteFile(left, []byte("[Interface]\nPrivateKey = x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dev, err := NewDevice("wireguard", "wgtest0", dir, true, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := dev.Sync(context.Background(), DeviceConfig{PrivateKey: kp.Private}); err != nil {
		t.Fatal(err)
	}
	if list, err := filepath.Glob(filepath.Join(dir, "*")); err != nil || !slices.Equal(list, []string{other}) {
		t.Errorf("left: %v, %v", list, err)
	}
}

// The userspace implementation goes on in the background, and with LOG_LEVEL
// it writes to the output of the command that started it: that must not keep
// the server from starting.
func TestRunLeavesBackground(t *testing.T) {
	t.Setenv("LOG_LEVEL", "debug")
	if out, err := run(t.Context(), "sh", "-c", `echo "level $LOG_LEVEL"`); err != nil || string(out) != "level \n" {
		t.Errorf("%q, %v", out, err)
	}
	start := time.Now()
	out, err := run(t.Context(), "sh", "-c", "sleep 60 & echo started")
	if err != nil || string(out) != "started\n" || time.Since(start) > 30*time.Second {
		t.Errorf("%q, %v after %v", out, err, time.Since(start))
	}
	if _, err := run(t.Context(), "sh", "-c", "sleep 60 & exit 3"); err == nil {
		t.Error("the error is lost")
	}
}

// The userspace implementation answers to the name that its interface had
// before it was given another one, for which there are no firewall rules: the
// clients must go.
func TestCheckClearsRenamedInterface(t *testing.T) {
	const key, peer = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	for _, own := range []bool{true, false} {
		dir := t.TempDir()
		calls := filepath.Join(dir, "calls")
		for name, body := range map[string]string{
			"wg": "echo \"$@\" >> " + calls + "\ncase \"$3\" in public-key) echo " + key + ";; peers) echo " + peer + ";; esac\n",
			"ip": "echo 'Device \"wgtest0\" does not exist.' >&2\nexit 1\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("PATH", dir)
		dev, err := NewDevice("wireguard", "wgtest0", t.TempDir(), true, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		public := key
		if !own {
			public = "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		}
		if at, err := dev.Check(t.Context(), public); at != Absent || err != nil {
			t.Fatalf("%v, %v", at, err)
		}
		done, err := os.ReadFile(calls)
		if err != nil {
			t.Fatal(err)
		}
		if removed := strings.Contains(string(done), "set wgtest0 peer "+peer+" remove"); removed != own {
			t.Errorf("own %v: %s", own, done)
		}
	}
}

// An MTU that is automatic again replaces the one that was set.
func TestAutomaticMTU(t *testing.T) {
	calls := fakeInterfaces(t, testPublicKey(t), testPublicKey(t), testPublicKey(t))
	d, err := newDevice("wireguard", "wg0", t.TempDir(), true, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	for _, mtu := range []int{1280, 0} {
		if err := d.Up(context.Background(), nil, mtu); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := os.ReadFile(calls)
	if set := regexp.MustCompile(`set dev wg0 mtu (\d+)`).FindAllStringSubmatch(string(got), -1); len(set) != 2 || set[0][1] != "1280" || set[1][1] != "1420" {
		t.Errorf("%v in\n%s", set, got)
	}
}
