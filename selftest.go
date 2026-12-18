package yggnet

// SelfTest spins up two independent nodes inside this process, peers
// them over loopback TCP, and verifies end to end that:
//
//  1. a listener created with Node.ListenTCP is reachable from the
//     other node's userspace TCP/IP stack (library path);
//  2. a Node.Forward rule successfully bridges a local, unmodified
//     kernel TCP service onto the yggdrasil network (forwarder path).
//
// It needs no root, no TUN device, no internet connection and no
// public peers; it is also the package's regression test.

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
)

// freePort asks the kernel for a currently unused TCP port, so the
// selftest is hermetic and can run alongside other yggnet instances.
func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// SelfTest runs the offline two-node verification suite.
func SelfTest(log core.Logger) error {
	linkPort, err := freePort()
	if err != nil {
		return fmt.Errorf("finding a free port: %w", err)
	}
	echoPort, err := freePort()
	if err != nil {
		return fmt.Errorf("finding a free port: %w", err)
	}
	fwdPort, err := freePort()
	if err != nil {
		return fmt.Errorf("finding a free port: %w", err)
	}
	localPort, err := freePort()
	if err != nil {
		return fmt.Errorf("finding a free port: %w", err)
	}

	_, privA, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	_, privB, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}

	cfgA := &Config{
		PrivateKey: base64.StdEncoding.EncodeToString(privA),
		Listen:     []string{fmt.Sprintf("tcp://127.0.0.1:%d", linkPort)},
	}
	cfgB := &Config{
		PrivateKey: base64.StdEncoding.EncodeToString(privB),
		Peers:      []string{fmt.Sprintf("tcp://127.0.0.1:%d", linkPort)},
	}

	nodeA, err := New(cfgA, log)
	if err != nil {
		return fmt.Errorf("starting node A: %w", err)
	}
	defer nodeA.Close()
	nodeB, err := New(cfgB, log)
	if err != nil {
		return fmt.Errorf("starting node B: %w", err)
	}
	defer nodeB.Close()

	log.Infoln("selftest: node A address:", nodeA.Address().String())
	log.Infoln("selftest: node B address:", nodeB.Address().String())

	// 1) library path: netstack listener on A, dial from B.
	echoLn, err := nodeA.ListenTCP(uint16(echoPort))
	if err != nil {
		return fmt.Errorf("node A ListenTCP: %w", err)
	}
	go serveEcho(echoLn)

	// 2) forwarder path: kernel echo service on A, forwarded onto ygg.
	localLn, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", localPort))
	if err != nil {
		return fmt.Errorf("local echo listener: %w", err)
	}
	go serveEcho(localLn)
	if err := nodeA.Forward([]ForwardRule{{
		Listen: fmt.Sprintf("%d", fwdPort),
		Target: fmt.Sprintf("127.0.0.1:%d", localPort),
	}}); err != nil {
		return fmt.Errorf("forward: %w", err)
	}

	tests := []struct {
		name   string
		target netip.AddrPort
	}{
		{"library (ListenTCP/Dial)", netip.AddrPortFrom(nodeA.Address(), uint16(echoPort))},
		{"forwarder (Forward)", netip.AddrPortFrom(nodeA.Address(), uint16(fwdPort))},
	}
	for _, test := range tests {
		if err := selfTestRoundTrip(nodeB, test.target); err != nil {
			return fmt.Errorf("%s: %w", test.name, err)
		}
		log.Infoln("selftest: PASS:", test.name)
	}

	// 3) dynamic forwards: add/remove at runtime with no restart,
	// existing connections survive removal.
	dynPort, err := freePort()
	if err != nil {
		return fmt.Errorf("finding a free port: %w", err)
	}
	dynLocal, err := freePort()
	if err != nil {
		return fmt.Errorf("finding a free port: %w", err)
	}
	dynLn, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", dynLocal))
	if err != nil {
		return fmt.Errorf("local echo listener: %w", err)
	}
	go serveEcho(dynLn)
	rule := ForwardRule{
		Listen: fmt.Sprintf("%d", dynPort),
		Target: fmt.Sprintf("127.0.0.1:%d", dynLocal),
	}
	if err := nodeA.AddForward(rule); err != nil {
		return fmt.Errorf("AddForward: %w", err)
	}
	dynTarget := netip.AddrPortFrom(nodeA.Address(), uint16(dynPort))
	conn, err := selfTestDial(nodeB, dynTarget)
	if err != nil {
		return fmt.Errorf("dial after AddForward: %w", err)
	}
	if err := echoRoundTrip(conn, "before removal"); err != nil {
		conn.Close()
		return fmt.Errorf("dynamic forward: %w", err)
	}
	if err := nodeA.RemoveForward(rule.Listen); err != nil {
		conn.Close()
		return fmt.Errorf("RemoveForward: %w", err)
	}
	// The already-established connection must keep working.
	if err := echoRoundTrip(conn, "still alive after removal"); err != nil {
		conn.Close()
		return fmt.Errorf("live conn after RemoveForward: %w", err)
	}
	conn.Close()
	// New dials must now be refused...
	if c, err := nodeB.Dial("tcp", dynTarget.String()); err == nil {
		c.Close()
		return errors.New("dial to removed forward unexpectedly succeeded")
	}
	// ...and re-adding must work again.
	if err := nodeA.AddForward(rule); err != nil {
		return fmt.Errorf("re-AddForward: %w", err)
	}
	if err := selfTestRoundTrip(nodeB, dynTarget); err != nil {
		return fmt.Errorf("dial after re-AddForward: %w", err)
	}
	log.Infoln("selftest: PASS: dynamic forward (AddForward/RemoveForward, live conn survives)")

	log.Infoln("selftest: all checks passed")
	return nil
}

// selfTestDial dials target from node, retrying until the ygg session
// is established.
func selfTestDial(node *Node, target netip.AddrPort) (net.Conn, error) {
	deadline := time.Now().Add(30 * time.Second)
	for {
		conn, err := node.Dial("tcp", target.String())
		if err == nil {
			return conn, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("could not reach %s within 30s: %w", target, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// echoRoundTrip writes a message on conn and verifies it comes back.
func echoRoundTrip(conn net.Conn, marker string) error {
	msg := []byte(fmt.Sprintf("hello %s", marker))
	if _, err := conn.Write(msg); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return fmt.Errorf("deadline: %w", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		return fmt.Errorf("read echo: %w", err)
	}
	if string(got) != string(msg) {
		return fmt.Errorf("echo mismatch: sent %q got %q", msg, got)
	}
	return nil
}

// selfTestRoundTrip dials target from node until the session is up,
// then verifies an echo round trip.
func selfTestRoundTrip(node *Node, target netip.AddrPort) error {
	conn, err := selfTestDial(node, target)
	if err != nil {
		return err
	}
	defer conn.Close()
	return echoRoundTrip(conn, "from yggnet")
}

func serveEcho(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}(conn)
	}
}
