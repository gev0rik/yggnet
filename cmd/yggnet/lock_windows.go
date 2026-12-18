//go:build windows

package main

import "crypto/ed25519"

// acquireInstanceLock is unix-only for now (advisory flock); on
// windows startup simply proceeds.
func acquireInstanceLock(pub ed25519.PublicKey) error { return nil }
