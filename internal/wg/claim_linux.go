package wg

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
)

// claimPrefix is what the names of the sockets of claim begin with.
var claimPrefix = "@wireguard-simpleui/"

// claims are the interfaces whose name this process has claimed.
var claims struct {
	sync.Mutex
	held map[string]net.Listener
}

// claimTries is how often claim tries to get a name that is taken, but not
// answered for.
const claimTries = 10

// claim makes this process the one of this program that serves the interface
// name on this host. It returns who does if another one does already.
//
// What says so is a socket with an abstract name: it is of the same network
// namespace as the interface, needs no file that two installations would have
// to share, and is gone with its process.
func claim(name string) (other string, err error) {
	claims.Lock()
	defer claims.Unlock()
	if claims.held[name] != nil {
		return "", nil
	}
	var l net.Listener
	for try := 1; ; try++ {
		if l, err = net.Listen("unix", claimPrefix+name); err == nil {
			break
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			return "", err
		}
		if other, err = claimant(name); other != "" || err != nil {
			return other, err
		}
		// Who has the name does not answer: it is starting, or was stopping
		// and is gone by now.
		if try == claimTries {
			return "", errors.New("a process that does not answer has it")
		}
		time.Sleep(20 * time.Millisecond)
	}
	go func() {
		for {
			c, err := l.Accept()
			switch {
			case errors.Is(err, net.ErrClosed):
				return
			case err != nil:
				time.Sleep(time.Second)
			default:
				_ = c.Close()
			}
		}
	}()
	if claims.held == nil {
		claims.held = map[string]net.Listener{}
	}
	claims.held[name] = l
	return "", nil
}

// unclaim gives a name that this process claimed back.
func unclaim(name string) {
	claims.Lock()
	defer claims.Unlock()
	if l := claims.held[name]; l != nil {
		_ = l.Close()
		delete(claims.held, name)
	}
}

// servedBy returns the process of this program that serves the interface name,
// "" if none does that is known, or this one.
func servedBy(name string) string {
	claims.Lock()
	defer claims.Unlock()
	if claims.held[name] != nil {
		return ""
	}
	by, _ := claimant(name)
	return by
}

// claimant returns which other process has claimed name, "" for none. It is an
// error when that process has other rights than this one: any user of the host
// could make the socket, and must not keep this server from doing its work.
func claimant(name string) (string, error) {
	c, err := net.DialTimeout("unix", claimPrefix+name, time.Second)
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer c.Close()
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return "", err
	}
	var by *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		by, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) //nolint:gosec // a file descriptor
	}); err != nil {
		return "", err
	}
	if cerr != nil {
		return "", cerr
	}
	if by.Uid != 0 && int(by.Uid) != os.Geteuid() {
		return "", fmt.Errorf("process %d of user %d has it", by.Pid, by.Uid)
	}
	if by.Pid == 0 {
		return "in a container", nil
	}
	return fmt.Sprintf("process %d", by.Pid), nil
}
