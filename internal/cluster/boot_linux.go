//go:build linux

package cluster

import (
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// bootID is the ID the kernel gives the running boot, or "".
var bootID = sync.OnceValue(func() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	id := strings.TrimSpace(string(b))
	if len(id) > 64 {
		return ""
	}
	return id
})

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
