//go:build !windows

package yggnet

import (
	"os"

	"golang.org/x/sys/unix"
)

// stdinForeground reports whether this process is in the foreground
// process group of the terminal attached to stdin.
func stdinForeground() bool {
	pgrp, err := unix.IoctlGetInt(int(os.Stdin.Fd()), unix.TIOCGPGRP)
	if err != nil {
		return false
	}
	return pgrp == unix.Getpgrp()
}
