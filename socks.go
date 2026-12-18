package yggnet

// A minimal SOCKS5 (RFC 1928) server that dials out through the
// node's userspace TCP/IP stack, so ordinary proxy-aware applications
// (curl, browsers, ssh via ProxyCommand, ...) can reach the yggdrasil
// network without the host joining it.
//
// Supported: CONNECT over TCP/IPv6 (domain names resolve through the
// node's configured DNS servers, if any), optional username/password
// auth (RFC 1929). Not supported (yet): BIND and UDP ASSOCIATE.

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"
)

const (
	socksVersion   = 0x05
	methodNoAuth   = 0x00
	methodUserPass = 0x02
	methodReject   = 0xFF

	cmdConnect = 0x01

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04
)

// ServeSOCKS starts the local SOCKS5 proxy described by cfg. It
// returns once the local listener is up; the proxy then runs in the
// background until the node is closed.
func (n *Node) ServeSOCKS(cfg SocksConfig) error {
	listen := cfg.Listen
	if listen == "" {
		listen = "127.0.0.1:1080"
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("starting SOCKS5 proxy: %w", err)
	}
	n.log.Infoln("SOCKS5 proxy listening on", listen, "(dials out through ygg)")
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				n.log.Debugf("SOCKS listener closed: %v", err)
				return
			}
			go n.socksServe(conn, cfg)
		}
	}()
	return nil
}

func (n *Node) socksServe(conn net.Conn, cfg SocksConfig) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	if err := n.socksHandshake(conn, cfg); err != nil {
		n.log.Debugf("SOCKS handshake failed: %v", err)
		return
	}

	cmd, host, port, err := n.socksReadRequest(conn)
	if err != nil {
		n.log.Debugf("SOCKS request failed: %v", err)
		return
	}
	if cmd != cmdConnect {
		// BIND and UDP ASSOCIATE are not supported.
		_, _ = conn.Write(socksReply(0x07, n.addr, 0))
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	remote, err := n.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		n.log.Debugf("SOCKS dial %s failed: %v", net.JoinHostPort(host, strconv.Itoa(int(port))), err)
		_, _ = conn.Write(socksReply(0x04, n.addr, 0)) // host unreachable
		return
	}
	defer remote.Close()

	if _, err := conn.Write(socksReply(0x00, n.addr, port)); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	done := make(chan struct{}, 2)
	copyDir := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyDir(remote, conn)
	go copyDir(conn, remote)
	<-done
	<-done
}

func (n *Node) socksHandshake(conn net.Conn, cfg SocksConfig) error {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != socksVersion {
		return fmt.Errorf("not SOCKS5")
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}

	if cfg.Username != "" || cfg.Password != "" {
		if !hasByte(methods, methodUserPass) {
			_, _ = conn.Write([]byte{socksVersion, methodReject})
			return fmt.Errorf("client does not support username/password auth")
		}
		if _, err := conn.Write([]byte{socksVersion, methodUserPass}); err != nil {
			return err
		}
		var ul [1]byte
		if _, err := io.ReadFull(conn, ul[:]); err != nil {
			return err
		}
		user := make([]byte, ul[0])
		if _, err := io.ReadFull(conn, user); err != nil {
			return err
		}
		var pl [1]byte
		if _, err := io.ReadFull(conn, pl[:]); err != nil {
			return err
		}
		pass := make([]byte, pl[0])
		if _, err := io.ReadFull(conn, pass); err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(user, []byte(cfg.Username)) != 1 ||
			subtle.ConstantTimeCompare(pass, []byte(cfg.Password)) != 1 {
			_, _ = conn.Write([]byte{0x01, 0x01}) // auth failure
			return fmt.Errorf("SOCKS authentication failed")
		}
		if _, err := conn.Write([]byte{0x01, 0x00}); err != nil {
			return err
		}
		return nil
	}

	if !hasByte(methods, methodNoAuth) {
		_, _ = conn.Write([]byte{socksVersion, methodReject})
		return fmt.Errorf("client demands an auth method we do not offer")
	}
	_, err := conn.Write([]byte{socksVersion, methodNoAuth})
	return err
}

func (n *Node) socksReadRequest(conn net.Conn) (cmd byte, host string, port uint16, err error) {
	var hdr [4]byte // VER CMD RSV ATYP
	if _, err = io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	if hdr[0] != socksVersion {
		err = fmt.Errorf("not SOCKS5")
		return
	}
	cmd = hdr[1]
	var hostBytes []byte
	switch hdr[3] {
	case atypIPv4:
		hostBytes = make([]byte, 4)
	case atypIPv6:
		hostBytes = make([]byte, 16)
	case atypDomain:
		var l [1]byte
		if _, err = io.ReadFull(conn, l[:]); err != nil {
			return
		}
		hostBytes = make([]byte, l[0])
	default:
		err = fmt.Errorf("unknown address type %d", hdr[3])
		return
	}
	if _, err = io.ReadFull(conn, hostBytes); err != nil {
		return
	}
	var portBytes [2]byte
	if _, err = io.ReadFull(conn, portBytes[:]); err != nil {
		return
	}
	port = binary.BigEndian.Uint16(portBytes[:])
	if hdr[3] == atypDomain {
		host = string(hostBytes)
	} else {
		var ip net.IP = hostBytes
		host = ip.String()
	}
	return
}

func socksReply(rep byte, bindAddr netip.Addr, port uint16) []byte {
	out := []byte{socksVersion, rep, 0x00, atypIPv6}
	a := bindAddr.As16()
	out = append(out, a[:]...)
	out = append(out, byte(port>>8), byte(port))
	return out
}

func hasByte(bs []byte, b byte) bool {
	for _, x := range bs {
		if x == b {
			return true
		}
	}
	return false
}
