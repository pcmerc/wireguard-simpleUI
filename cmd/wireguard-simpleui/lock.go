package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// errLocked is returned by lockDataDir while another process holds the lock.
var errLocked = errors.New("the data directory is in use by another process")

// lockDataDir takes an exclusive lock on the data directory, held until the
// returned file is closed (or the process ends). The service holds it while
// it runs, so a restore cannot replace the data under it. The lock is
// advisory (flock); a file system without locks returns another error.
func lockDataDir(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, "wireguard-simpleui.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errLocked
		}
		return nil, err
	}
	return f, nil
}
