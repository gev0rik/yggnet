// Package yggnet runs a Yggdrasil network node entirely in userspace.
//
// It uses the yggdrasil-go core (routing, DHT, encrypted sessions) and
// wireguard-go's userspace TCP/IP stack (gVisor netstack) instead of a
// kernel TUN device. The result:
//
//   - no root privileges and no network interface are needed;
//   - the node's yggdrasil IPv6 address exists only inside this process;
//   - anything the process does not explicitly listen for is invisible
//     to the rest of the yggdrasil network (a port scan of the address
//     sees only what you chose to expose).
//
// Typical use:
//
//	node, err := yggnet.New(cfg, yggnet.NewLogger(os.Stdout, yggnet.LogInfo))
//	ln, err := node.ListenTCP(8080) // listening on the ygg IPv6
//	// ... or expose existing local services without touching them:
//	err = node.Forward(cfg.Forward) // ygg:22 -> 127.0.0.1:22 etc.
package yggnet

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/ipv6rwc"
	"github.com/yggdrasil-network/yggdrasil-go/src/multicast"
	wgtun "golang.zx2c4.com/wireguard/tun"
	wgns "golang.zx2c4.com/wireguard/tun/netstack"
)

// tunOffsetBytes matches wireguard-go's TUN_OFFSET_BYTES convention
// (sizeof(virtio_net_hdr)), which the netstack device expects.
const tunOffsetBytes = 80

// Node is a userspace Yggdrasil node with its own yggdrasil identity and
// address. It is safe for concurrent use.
type Node struct {
	core   *core.Core
	rwc    *ipv6rwc.ReadWriteCloser
	dev    wgtun.Device
	net    *wgns.Net
	mc     *multicast.Multicast
	log    core.Logger
	addr   netip.Addr
	subnet netip.Addr
	mtu    int

	closeOnce sync.Once
	closed    chan struct{}

	fwdMu sync.Mutex
	fwd   map[string]*forwardEntry
}

// New starts a node for the given configuration. The returned node has
// its yggdrasil IPv6 address assigned to an in-process TCP/IP stack;
// use the Listen*/Dial methods, Forward or ServeSOCKS to put services on
// the yggdrasil network.
func New(cfg *Config, logger core.Logger) (*Node, error) {
	if logger == nil {
		logger = NewLogger(nil, LogWarn)
	}

	priv, err := cfg.PrivateKeyBytes()
	if err != nil {
		return nil, err
	}
	cert, err := selfSignedCert(priv)
	if err != nil {
		return nil, fmt.Errorf("generating self-signed certificate: %w", err)
	}

	opts := []core.SetupOption{}
	if len(cfg.NodeInfo) > 0 {
		opts = append(opts, core.NodeInfo(cfg.NodeInfo))
	}
	// Do not allow peering with nodes announcing a yggdrasil address,
	// same policy the daemon applies by default.
	yggRange := net.IPNet{IP: net.ParseIP("200::"), Mask: net.CIDRMask(7, 128)}
	opts = append(opts, core.PeerFilter(func(ip net.IP) bool {
		return !yggRange.Contains(ip)
	}))
	for _, l := range cfg.Listen {
		opts = append(opts, core.ListenAddress(l))
	}
	for _, p := range cfg.Peers {
		opts = append(opts, core.Peer{URI: p})
	}
	if cfg.GroupPassword != "" {
		opts = append(opts, core.GroupPassword(cfg.GroupPassword))
	}
	for _, allowed := range cfg.AllowedPublicKeys {
		kb, err := hex.DecodeString(allowed)
		if err != nil {
			// normalize() validates this; be defensive anyway.
			return nil, fmt.Errorf("bad AllowedPublicKeys entry: %w", err)
		}
		opts = append(opts, core.AllowedPublicKey(ed25519.PublicKey(kb)))
	}

	c, err := core.New(cert, logger, opts...)
	if err != nil {
		return nil, fmt.Errorf("starting yggdrasil core: %w", err)
	}
	rwc := ipv6rwc.NewReadWriteCloser(c)
	rwc.SetMTU(rwc.MaxMTU())

	var a16 [16]byte = rwc.Address()
	sn := rwc.Subnet()
	var s16 [16]byte
	copy(s16[:8], sn[:8])
	mtu := int(rwc.MTU())

	dns := make([]netip.Addr, 0, len(cfg.DNS))
	for _, s := range cfg.DNS {
		d, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("bad DNS server address %q: %w", s, err)
		}
		dns = append(dns, d)
	}

	dev, nsnet, err := wgns.CreateNetTUN([]netip.Addr{netip.AddrFrom16(a16), netip.AddrFrom16(s16)}, dns, mtu)
	if err != nil {
		c.Stop()
		return nil, fmt.Errorf("creating userspace TCP/IP stack: %w", err)
	}

	n := &Node{
		core:   c,
		rwc:    rwc,
		dev:    dev,
		net:    nsnet,
		log:    logger,
		addr:   netip.AddrFrom16(a16),
		subnet: netip.AddrFrom16(s16),
		mtu:    mtu,
		closed: make(chan struct{}),
		fwd:    make(map[string]*forwardEntry),
	}

	// Optional LAN multicast discovery.
	if len(cfg.Multicast) > 0 {
		mopts := make([]multicast.SetupOption, 0, len(cfg.Multicast))
		for _, mi := range cfg.Multicast {
			mc, err := mi.multicastInterface()
			if err != nil {
				n.log.Warnf("ignoring bad multicast interface config: %v", err)
				continue
			}
			mopts = append(mopts, mc)
		}
		if len(mopts) > 0 {
			if mc, err := multicast.New(c, logger, mopts...); err != nil {
				n.log.Warnf("multicast discovery unavailable: %v", err)
			} else {
				n.mc = mc
			}
		}
	}

	go n.pumpFromYgg()
	go n.pumpToYgg()

	if len(cfg.Peers) == 0 && len(cfg.Listen) == 0 && len(cfg.Multicast) == 0 {
		n.log.Warnln("no peers, listeners or multicast configured - this node is isolated")
	}

	return n, nil
}

// Address returns the node's yggdrasil IPv6 address (200::/7 range).
func (n *Node) Address() netip.Addr { return n.addr }

// Subnet returns the node's yggdrasil /64 routed subnet address
// (300::/7 range) as an IPv6 address.
func (n *Node) Subnet() netip.Addr { return n.subnet }

// PublicKey returns the node's ed25519 public key.
func (n *Node) PublicKey() ed25519.PublicKey { return n.core.PublicKey() }

// MTU returns the MTU of the userspace TCP/IP stack.
func (n *Node) MTU() int { return n.mtu }

// Net exposes the underlying userspace TCP/IP stack. This is an escape
// hatch for advanced uses; prefer the Listen*/Dial helpers below.
func (n *Node) Net() *wgns.Net { return n.net }

// Core exposes the underlying yggdrasil core. Advanced uses only.
func (n *Node) Core() *core.Core { return n.core }

// ListenTCP listens for TCP connections on the node's yggdrasil address
// and the given port, entirely inside this process.
func (n *Node) ListenTCP(port uint16) (net.Listener, error) {
	return n.net.ListenTCPAddrPort(netip.AddrPortFrom(n.addr, port))
}

// ListenUDP binds a UDP socket on the node's yggdrasil address and the
// given port, entirely inside this process.
func (n *Node) ListenUDP(port uint16) (net.PacketConn, error) {
	return n.net.ListenUDPAddrPort(netip.AddrPortFrom(n.addr, port))
}

// Dial connects to a service on the yggdrasil network through this
// node's userspace TCP/IP stack. Network must be "tcp" or "udp" (with
// optional 4/6 suffix). If DNS servers were configured, hostnames are
// resolved through them over the yggdrasil network.
func (n *Node) Dial(network, address string) (net.Conn, error) {
	return n.net.DialContext(context.Background(), network, address)
}

// DialContext is like Dial with a context.
func (n *Node) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return n.net.DialContext(ctx, network, address)
}

// Close shuts down the node, its userspace TCP/IP stack and all
// listeners created through it. It is safe to call more than once.
func (n *Node) Close() error {
	var err error
	n.closeOnce.Do(func() {
		close(n.closed)
		if n.mc != nil {
			_ = n.mc.Stop()
		}
		// Close forward listeners; their live connections end with
		// the netstack on dev.Close below.
		n.fwdMu.Lock()
		for _, e := range n.fwd {
			_ = e.ln.Close()
		}
		n.fwdMu.Unlock()
		n.core.Stop()
		err = n.dev.Close()
	})
	return err
}

// pumpFromYgg moves packets arriving from the yggdrasil network into
// the userspace TCP/IP stack.
func (n *Node) pumpFromYgg() {
	defer func() {
		// The netstack device does not tolerate concurrent Write/Close
		// in every corner case; never let a pump take the process down.
		if r := recover(); r != nil {
			n.log.Debugf("ygg->netstack pump stopped: %v", r)
		}
	}()
	buf := make([]byte, tunOffsetBytes+65535)
	for {
		nr, err := n.rwc.Read(buf[tunOffsetBytes:])
		if err != nil {
			n.log.Debugln("ygg->netstack pump stopped:", err)
			return
		}
		if nr == 0 {
			continue
		}
		select {
		case <-n.closed:
			return
		default:
		}
		if _, err := n.dev.Write([][]byte{buf[:tunOffsetBytes+nr]}, tunOffsetBytes); err != nil {
			n.log.Debugf("ygg->netstack pump stopped: %v", err)
			return
		}
	}
}

// pumpToYgg moves packets generated by the userspace TCP/IP stack out
// onto the yggdrasil network.
func (n *Node) pumpToYgg() {
	defer func() {
		if r := recover(); r != nil {
			n.log.Debugf("netstack->ygg pump stopped: %v", r)
		}
	}()
	bufs := make([][]byte, 1)
	sizes := make([]int, 1)
	bufs[0] = make([]byte, tunOffsetBytes+65535)
	for {
		nr, err := n.dev.Read(bufs, sizes, tunOffsetBytes)
		if err != nil {
			n.log.Debugf("netstack->ygg pump stopped: %v", err)
			return
		}
		if nr <= 0 || sizes[0] <= 0 {
			continue
		}
		select {
		case <-n.closed:
			return
		default:
		}
		pkt := bufs[0][tunOffsetBytes : tunOffsetBytes+sizes[0]]
		if _, err := n.rwc.Write(pkt); err != nil {
			// Common for link-local noise etc; just drop.
			n.log.Traceln("dropping outbound packet:", err)
		}
	}
}

// selfSignedCert creates the throwaway X.509 certificate the yggdrasil
// core uses for TLS-based peering, mirroring what the daemon does.
func selfSignedCert(priv ed25519.PrivateKey) (*tls.Certificate, error) {
	pub := priv.Public().(ed25519.PublicKey)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: hex.EncodeToString(pub),
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, nil
}
