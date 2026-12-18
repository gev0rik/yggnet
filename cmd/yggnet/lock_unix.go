//go:build !windows

package main

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// lockFile is kept open for the process lifetime; the kernel releases
// the advisory lock when the process exits, whatever way it does.
var lockFile *os.File

// acquireInstanceLock refuses to let two nodes with the SAME key run
// at once (two processes sharing one yggdrasil identity would fight
// over sessions). Different keys are unaffected. Locking is advisory:
// if the lock cannot be taken for any reason, startup proceeds.
func acquireInstanceLock(pub ed25519.PublicKey) error {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = os.TempDir()
	}
	path := filepath.Join(dir, fmt.Sprintf("yggnet-%x.lock", pub[:8]))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil // cannot lock here: don't block startup
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return fmt.Errorf("another yggnet instance with this key is already running (lock file: %s) - refusing to start a second node with the same identity", path)
	}
	lockFile = f
	return nil
}
