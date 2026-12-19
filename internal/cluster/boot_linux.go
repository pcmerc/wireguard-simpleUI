//go:build linux

package cluster

import (
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// bootIDPath is where the kernel gives the ID of the running boot.
var bootIDPath = "/proc/sys/kernel/random/boot_id"

// bootIDCache holds the boot ID once it was read: it does not change while
// the process runs.
var bootIDCache struct {
	sync.Mutex
	id string
}

// bootID returns the ID the kernel gives the running boot, or "" when it
// cannot be read. A failed read, for example while no file descriptor is
// left, is tried again at the next call rather than kept for the life of
// the process.
func bootID() string {
	bootIDCache.Lock()
	defer bootIDCache.Unlock()
	if bootIDCache.id == "" {
		bootIDCache.id = readBootID(bootIDPath)
	}
	return bootIDCache.id
}

func readBootID(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	id := strings.TrimSpace(string(b))
	if len(id) > 64 {
		return ""
	}
	return id
}

// systemBoot returns the ID of the running boot and the time since it
// started by CLOCK_BOOTTIME, which counts suspend and which neither
// settimeofday nor NTP can set.
func systemBoot() (string, time.Duration, bool) {
	id := bootID()
	if id == "" {
		return "", 0, false
	}
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return "", 0, false
	}
	return id, time.Duration(ts.Nano()), true
}
