package auditfwd

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// limitUnacked makes the kernel end a connection when what was sent over it
// is not acknowledged for unackedTimeout; by default it tries for a quarter
// of an hour, during which entries seem to be received.
func limitUnacked(_, _ string, rc syscall.RawConn) error {
	var err error
	if cerr := rc.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(unackedTimeout.Milliseconds()))
	}); cerr != nil {
		return cerr
	}
	return err
}
