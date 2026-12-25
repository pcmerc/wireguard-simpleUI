package wg

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Other packages' tests, and a server on this host, have names of their own.
func TestMain(m *testing.M) {
	claimPrefix = fmt.Sprintf("@wireguard-simpleui-test-%d/", os.Getpid())
	os.Exit(m.Run())
}

// An interface that another installation of this program serves is left to it,
// whatever its key, and for a while after that is gone: it may be restarting.
// So is the host when that serves another interface: the firewall rules of both
// have the same names.
func TestOtherInstallation(t *testing.T) {
	ctx := context.Background()
	for i := range 4 {
		manage, elsewhere := i%2 == 0, i > 1
		name := "wg7"
		if elsewhere {
			name = hostClaim
		}
		calls := fakeTools(t, nil, false)
		other, err := net.Listen("unix", claimPrefix+name)
		if err != nil {
			t.Fatal(err)
		}
		go func(l net.Listener) {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}(other)
		dev, err := newDevice("wireguard", "wg7", t.TempDir(), manage, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		d := dev.(*cliDevice)
		left := func(when string) {
			t.Helper()
			at, err := d.Check(ctx, "")
			var foreign *ForeignError
			if at != Vacant || !errors.As(err, &foreign) || foreign.Process != fmt.Sprintf("process %d", os.Getpid()) || foreign.Elsewhere != elsewhere || !strings.Contains(err.Error(), "another installation") {
				t.Fatalf("%s: %d %v", when, at, err)
			}
			if got, _ := os.ReadFile(calls); strings.Trim(strings.ReplaceAll(string(got), "show wg7 public-key", ""), "\n") != "" {
				t.Fatalf("%s: the interface was changed: %s", when, got)
			}
		}
		left("beside it")
		left("again")
		_ = other.Close()
		left("it is gone")
		if other, err = net.Listen("unix", claimPrefix+name); err != nil {
			t.Fatalf("it cannot come back: %v", err)
		}
		_ = other.Close()
		d.served.seen, d.host.seen = time.Now().Add(-otherWait), time.Now().Add(-otherWait)
		if _, err := d.Check(ctx, ""); err != nil {
			t.Fatalf("long gone: %v", err)
		}
		for _, name := range []string{"wg7", hostClaim} {
			if l, err := net.Listen("unix", claimPrefix+name); err == nil {
				_ = l.Close()
				t.Fatalf("%s is still free", name)
			}
			if by, err := claim(name); by != "" || err != nil {
				t.Fatalf("claimed twice by one process: %q %v", by, err)
			}
			unclaim(name)
		}
	}
}

func unclaim(name string) {
	_ = claims.held[name].Close()
	delete(claims.held, name)
}

// A name that somebody else on the host took does not stop the server, and is
// claimed once it is free.
func TestClaimLater(t *testing.T) {
	ctx := context.Background()
	fakeTools(t, nil, false)
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: claimPrefix + hostClaim}); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	dev, err := newDevice("wireguard", "wg9", t.TempDir(), true, slog.New(slog.NewTextHandler(&log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	d := dev.(*cliDevice)
	for range 3 {
		if _, err := d.Check(ctx, ""); err != nil || !d.served.held || d.host.held {
			t.Fatalf("%v %v %v", err, d.served.held, d.host.held)
		}
	}
	if n := strings.Count(log.String(), "is not known"); n != 1 {
		t.Errorf("logged %d times", n)
	}
	_ = syscall.Close(fd)
	if _, err := d.Check(ctx, ""); err != nil || !d.host.held {
		t.Fatalf("once it is free: %v %v", err, d.host.held)
	}
	unclaim("wg9")
	unclaim(hostClaim)
}

// The interface that another process serves with the same key is not removed:
// that is this server, or a copy of it.
func TestRemoveOthersServed(t *testing.T) {
	ctx := context.Background()
	own := testPublicKey(t)
	calls := fakeInterfaces(t, own, testPublicKey(t), testPublicKey(t))
	other, err := net.Listen("unix", claimPrefix+"wg0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := other.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	dev, err := newDevice("wireguard", "wg1", t.TempDir(), true, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	var foreign *ForeignError
	if names, err := dev.RemoveOthers(ctx, own); !errors.As(err, &foreign) || !foreign.Elsewhere || foreign.Interface != "wg0" || len(names) != 0 {
		t.Errorf("%v %v", names, err)
	}
	if got, _ := os.ReadFile(calls); strings.Contains(string(got), "del") || strings.Contains(string(got), "remove") {
		t.Errorf("it was changed: %s", got)
	}
	_ = other.Close()
	if names, err := dev.RemoveOthers(ctx, own); err != nil || len(names) != 1 {
		t.Errorf("once that is gone: %v %v", names, err)
	}
}

// A process that has the name, but does not answer for it, is starting or was
// stopping: the name is not taken for this one's before it is.
func TestClaimUnanswered(t *testing.T) {
	bind := func() int {
		fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: claimPrefix + "wg8"}); err != nil {
			t.Fatal(err)
		}
		return fd
	}
	first := bind()
	if other, err := claim("wg8"); other != "" || err == nil || claims.held["wg8"] != nil {
		t.Errorf("%q %v", other, err)
	}
	time.AfterFunc(50*time.Millisecond, func() { _ = syscall.Listen(first, 1) })
	if other, err := claim("wg8"); other == "" || err != nil {
		t.Errorf("it answers after a moment: %q %v", other, err)
	}
	_ = syscall.Close(first)
	second := bind()
	time.AfterFunc(50*time.Millisecond, func() { _ = syscall.Close(second) })
	if other, err := claim("wg8"); other != "" || err != nil || claims.held["wg8"] == nil {
		t.Fatalf("it is gone after a moment: %q %v", other, err)
	}
	unclaim("wg8")
}
