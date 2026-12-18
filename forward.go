package yggnet

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// parseListenPort parses a ForwardRule Listen field: a bare port ("22")
// or an addr:port form whose host may be empty or unspecified.
func parseListenPort(s string) (host string, port uint16, err error) {
	if p, err := strconv.ParseUint(s, 10, 16); err == nil {
		return "", uint16(p), nil
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, fmt.Errorf("expected port or host:port, got %q", s)
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return "", 0, fmt.Errorf("bad port in %q", s)
	}
	return host, uint16(p), nil
}

func splitHostPort(s string) (string, uint16, error) {
	_, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, err
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return "", 0, fmt.Errorf("bad port in %q", s)
	}
	return s, uint16(p), nil
}

// resolveListen resolves a ForwardRule Listen field to the address the
// node should bind on the userspace TCP/IP stack.
func (n *Node) resolveListen(s string) (netip.AddrPort, error) {
	host, port, err := parseListenPort(s)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if host == "" {
		return netip.AddrPortFrom(n.addr, port), nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("bad listen address %q: %w", host, err)
	}
	if ip.IsUnspecified() {
		return netip.AddrPortFrom(n.addr, port), nil
	}
	if ip == n.addr || ip == n.subnet {
		return netip.AddrPortFrom(ip, port), nil
	}
	return netip.AddrPort{}, fmt.Errorf("listen address %s is not this node's ygg address", ip)
}

// forwardEntry is one live forwarder.
type forwardEntry struct {
	rule ForwardRule
	ap   netip.AddrPort
	ln   net.Listener
}

// Forward starts one TCP forwarder per rule. It is equivalent to
// calling AddForward for each rule and exists for config startup.
func (n *Node) Forward(rules []ForwardRule) error {
	for _, rule := range rules {
		if err := n.AddForward(rule); err != nil {
			return err
		}
	}
	return nil
}

// AddForward starts forwarding rule.Listen on the node's yggdrasil
// address to the local TCP service at rule.Target. It can be called at
// any time while the node runs: nothing is restarted, existing
// forwarders and live connections are untouched.
func (n *Node) AddForward(rule ForwardRule) error {
	ap, err := n.resolveListen(rule.Listen)
	if err != nil {
		return fmt.Errorf("forward %q: %w", rule.Listen, err)
	}
	if _, _, err := splitHostPort(rule.Target); err != nil {
		return fmt.Errorf("forward %q target %q: %w", rule.Listen, rule.Target, err)
	}
	key := ap.String()
	n.fwdMu.Lock()
	defer n.fwdMu.Unlock()
	if _, ok := n.fwd[key]; ok {
		return fmt.Errorf("forward %q is already active", rule.Listen)
	}
	// A listener removed a moment ago releases its port asynchronously
	// inside the userspace stack, so briefly retry when rebinding.
	var ln net.Listener
	for attempt := 0; ; attempt++ {
		ln, err = n.net.ListenTCPAddrPort(ap)
		if err == nil || attempt >= 4 || !strings.Contains(err.Error(), "in use") {
			break
		}
		time.Sleep(time.Duration(attempt+1) * 200 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("forward %q: %w", rule.Listen, err)
	}
	n.fwd[key] = &forwardEntry{rule: rule, ap: ap, ln: ln}
	n.log.Infoln("forwarding", ap.String(), "->", rule.Target)
	go n.forwardAccept(ln, rule.Target)
	return nil
}

// RemoveForward stops accepting NEW connections on the given listen
// address. Established connections continue until they finish on their
// own (graceful): a running ssh session through the forwarder is not
// disturbed, only fresh dials are refused.
func (n *Node) RemoveForward(listen string) error {
	ap, err := n.resolveListen(listen)
	if err != nil {
		return fmt.Errorf("forward %q: %w", listen, err)
	}
	key := ap.String()
	n.fwdMu.Lock()
	entry, ok := n.fwd[key]
	if ok {
		delete(n.fwd, key)
	}
	n.fwdMu.Unlock()
	if !ok {
		return fmt.Errorf("forward %q is not active", listen)
	}
	if err := entry.ln.Close(); err != nil {
		n.log.Debugf("closing forward listener %s: %v", ap, err)
	}
	n.log.Infoln("stopped forwarding", ap.String(), "(existing connections continue)")
	return nil
}

// Forwards returns the currently active forward rules.
func (n *Node) Forwards() []ForwardRule {
	n.fwdMu.Lock()
	defer n.fwdMu.Unlock()
	rules := make([]ForwardRule, 0, len(n.fwd))
	for _, e := range n.fwd {
		rules = append(rules, e.rule)
	}
	return rules
}

// ReloadForwards reconciles the active forwarders with newRules
// (e.g. after editing the config file): rules that appear are started,
// rules that disappear stop accepting new connections, unchanged
// rules and all live connections are left completely alone. No
// restart, no dropped sessions.
func (n *Node) ReloadForwards(newRules []ForwardRule) error {
	wanted := make(map[string]ForwardRule)
	for _, r := range newRules {
		ap, err := n.resolveListen(r.Listen)
		if err != nil {
			n.log.Warnf("reload: skipping bad rule %q: %v", r.Listen, err)
			continue
		}
		if _, _, err := splitHostPort(r.Target); err != nil {
			n.log.Warnf("reload: skipping rule %q: %v", r.Listen, err)
			continue
		}
		wanted[ap.String()] = r
	}

	current := make(map[string]ForwardRule)
	for _, r := range n.Forwards() {
		ap, err := n.resolveListen(r.Listen)
		if err != nil {
			continue // unreachable: validated at add time
		}
		current[ap.String()] = r
	}

	for key, r := range wanted {
		if _, ok := current[key]; !ok {
			if err := n.AddForward(r); err != nil {
				n.log.Errorf("reload: %v", err)
			}
		}
	}
	for key, r := range current {
		if _, ok := wanted[key]; !ok {
			if err := n.RemoveForward(r.Listen); err != nil {
				n.log.Errorf("reload: %v", err)
			}
		}
	}
	return nil
}

func (n *Node) forwardAccept(ln net.Listener, target string) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			n.log.Debugf("forward listener %s closed: %v", ln.Addr(), err)
			return
		}
		go n.forwardConn(conn, target)
	}
}

func (n *Node) forwardConn(ygg net.Conn, target string) {
	defer ygg.Close()
	local, err := (&net.Dialer{Timeout: 10 * time.Second}).Dial("tcp", target)
	if err != nil {
		n.log.Warnf("forward: dial %s failed: %v", target, err)
		return
	}
	defer local.Close()

	done := make(chan struct{}, 2)
	copyDir := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		// Half-close so protocols that rely on EOF (HTTP, SSH
		// negotiation) behave properly.
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyDir(local, ygg) // ygg -> local
	go copyDir(ygg, local) // local -> ygg
	<-done
	<-done
}
