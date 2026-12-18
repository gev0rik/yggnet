package yggnet

import (
	"io"
	"testing"
)

// TestSelfTest runs the offline two-node verification suite: two
// in-process nodes peered over loopback TCP, a netstack listener, and
// a forwarder bridging a local kernel TCP service.
func TestSelfTest(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping network selftest in -short mode")
	}
	if err := SelfTest(NewLogger(io.Discard, LogWarn)); err != nil {
		t.Fatal(err)
	}
}
