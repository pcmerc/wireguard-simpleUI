//go:build !linux

package cluster

import "time"

// systemBoot has no boot clock to read outside Linux.
func systemBoot() (string, time.Duration, bool) { return "", 0, false }
