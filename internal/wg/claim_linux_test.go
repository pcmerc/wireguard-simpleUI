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
func TestOtherInstallation(t *testing.T) {
	ctx := context.Background()
	for _, manage := range []bool{true, false} {
		calls := fakeTools(t, nil, false)
		other, err := net.Listen("unix", claimPrefix+"wg7")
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
			if at != Vacant || !errors.As(err, &foreign) || foreign.Process != fmt.Sprintf("process %d", os.Getpid()) || !strings.Contains(err.Error(), "another installation") {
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
		if other, err = net.Listen("unix", claimPrefix+"wg7"); err != nil {
			t.Fatalf("it cannot come back: %v", err)
		}
		_ = other.Close()
		d.otherSeen = time.Now().Add(-otherWait)
		if _, err := d.Check(ctx, ""); err != nil {
			t.Fatalf("long gone: %v", err)
		}
		if l, err := net.Listen("unix", claimPrefix+"wg7"); err == nil {
			_ = l.Close()
			t.Fatal("the name is still free")
		}
		if by, err := claim("wg7"); by != "" || err != nil {
			t.Fatalf("claimed twice by one process: %q %v", by, err)
		}
		_ = claims.held["wg7"].Close()
		delete(claims.held, "wg7")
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
	_ = claims.held["wg8"].Close()
	delete(claims.held, "wg8")
}
