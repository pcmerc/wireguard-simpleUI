package wg

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"runtime"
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
		left := func(when string, gone bool) {
			t.Helper()
			at, err := d.Check(ctx, "")
			for _, err := range []error{err, d.Claim()} {
				var foreign *ForeignError
				if at != Vacant || !errors.As(err, &foreign) || foreign.Process != fmt.Sprintf("process %d", os.Getpid()) || foreign.Elsewhere != elsewhere || foreign.Gone != gone || !strings.Contains(err.Error(), "another installation") {
					t.Fatalf("%s: %d %v", when, at, err)
				}
			}
			if len(claims.held) != 0 {
				t.Fatalf("%s: claimed %v", when, claims.held)
			}
			if got, _ := os.ReadFile(calls); strings.Trim(strings.ReplaceAll(string(got), "show wg7 public-key", ""), "\n") != "" {
				t.Fatalf("%s: the interface was changed: %s", when, got)
			}
		}
		left("beside it", false)
		left("again", false)
		_ = other.Close()
		left("it is gone", true)
		if other, err = net.Listen("unix", claimPrefix+name); err != nil {
			t.Fatalf("it cannot come back: %v", err)
		}
		_ = other.Close()
		d.served.seen, d.host.seen = time.Now().Add(-otherWait), time.Now().Add(-otherWait)
		if _, err := d.Check(ctx, ""); err != nil || len(claims.held) != 0 {
			t.Fatalf("long gone: %v, claimed %v", err, claims.held)
		}
		if err := d.Claim(); err != nil {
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
		}
		again, err := newDevice("wireguard", "wg7", t.TempDir(), manage, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := again.Check(ctx, ""); err != nil {
			t.Fatalf("another installation, though it is this process: %v", err)
		}
		unclaim("wg7")
		unclaim(hostClaim)
	}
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
		if _, err := d.Check(ctx, ""); err != nil || d.served.held || d.host.held {
			t.Fatalf("%v %v %v", err, d.served.held, d.host.held)
		}
	}
	for range 3 {
		if err := d.Claim(); err != nil || !d.served.held || d.host.held {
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

// serves answers for name as another process of this program does.
func serves(t *testing.T, name string) (stop func()) {
	t.Helper()
	l, err := net.Listen("unix", claimPrefix+name)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	return func() { _ = l.Close() }
}

// asOther runs f with the rights of another user of the host.
func asOther(t *testing.T, f func() func()) func() {
	t.Helper()
	runtime.LockOSThread() // the rights are those of a thread
	defer runtime.UnlockOSThread()
	as := func(uid int) {
		if _, _, err := syscall.RawSyscall(syscall.SYS_SETRESUID, ^uintptr(0), uintptr(uid), ^uintptr(0)); err != 0 {
			t.Fatal(err)
		}
	}
	as(65534)
	defer as(0)
	return f()
}

// What two installations have of the names, and what each means.
func TestOthers(t *testing.T) {
	const live, gone, taken, free = "live", "gone", "taken by another user", ""
	for _, tt := range []struct {
		served, host    string // who has the interface, and the host
		elsewhere, ends bool
		none            bool
	}{
		{served: free, host: free, none: true},
		{served: live, host: live},
		{served: live, host: free}, // a version that only claims the interface
		{served: live, host: gone},
		{served: free, host: live, elsewhere: true},
		{served: gone, host: live, elsewhere: true},
		{served: gone, host: free, ends: true},
		{served: gone, host: gone, ends: true},
		{served: free, host: gone, elsewhere: true, ends: true},
		// Who has the interface is not known: then it can be the same one.
		{served: taken, host: live},
		{served: taken, host: free, none: true},
	} {
		if tt.served == taken && os.Geteuid() != 0 {
			continue // this needs the rights of root
		}
		fakeTools(t, nil, false)
		dev, err := newDevice("wireguard", "wg6", t.TempDir(), true, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		d := dev.(*cliDevice)
		var after []func()
		for _, x := range []struct {
			is, name string
			c        *claimed
		}{{tt.served, "wg6", &d.served}, {tt.host, hostClaim, &d.host}} {
			switch x.is {
			case live:
				after = append(after, serves(t, x.name))
			case gone:
				x.c.other, x.c.seen = "process 1", time.Now()
			case taken:
				after = append(after, asOther(t, func() func() { return serves(t, x.name) }))
			}
		}
		got := d.others()
		switch {
		case tt.none != (got == nil):
			t.Errorf("%+v: %v", tt, got)
		case got != nil && (got.Elsewhere != tt.elsewhere || got.Gone != tt.ends):
			t.Errorf("%+v: %+v", tt, *got)
		}
		for _, f := range after {
			f()
		}
	}
}

// One that claims the interface, but not the host, gives the interface back.
func TestClaimBoth(t *testing.T) {
	fakeTools(t, nil, false)
	dev, err := newDevice("wireguard", "wg6", t.TempDir(), true, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dev.Check(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	stop := serves(t, hostClaim)
	var foreign *ForeignError
	if err := dev.Claim(); !errors.As(err, &foreign) || !foreign.Elsewhere || foreign.Gone || len(claims.held) != 0 {
		t.Errorf("%v, claimed %v", err, claims.held)
	}
	stop()
	if _, err := dev.Check(context.Background(), ""); !errors.As(err, &foreign) || !foreign.Gone || len(claims.held) != 0 {
		t.Errorf("%v, claimed %v", err, claims.held)
	}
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
	// Without clients that one serves nobody, as this one may.
	fakeInterfaces(t, own, testPublicKey(t), "")
	if names, err := dev.RemoveOthers(ctx, own); err != nil || len(names) != 0 {
		t.Errorf("without clients: %v %v", names, err)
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
