//go:build windows

package yggnet

// stdinForeground: windows has no job-control suspension of background
// processes, so a console stdin is always safe to read there.
func stdinForeground() bool { return true }
