// Command yggnet runs a Yggdrasil node entirely in userspace: no root,
// no TUN interface, and the yggdrasil IPv6 address exists only inside
// this process. It can forward local services onto the yggdrasil
// network and expose a local SOCKS5 proxy that dials out through it.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/yggdrasil-network/yggdrasil-go/src/address"

	"github.com/gev0rik/yggnet"
)

func main() {
	var (
		configPath = flag.String("config", "", "path to the HJSON config file")
		genconf    = flag.Bool("genconf", false, "write a new config with a fresh key to -config (or stdout) and exit")
		getaddr    = flag.Bool("address", false, "print the yggdrasil IPv6 address of the key in -config and exit")
		selftest   = flag.Bool("selftest", false, "run the offline two-node verification suite and exit")
		loglevel   = flag.String("loglevel", "info", "error|warn|info|debug|trace")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `yggnet - a Yggdrasil node that lives entirely in userspace.
No root, no TUN interface: the ygg address exists only inside this process,
and only the services you configure are reachable on it.

Getting started on a new machine:

  1. Create a config with a fresh key:
       yggnet -genconf -config node.json

  2. (optional) Check which ygg address that key will have:
       yggnet -config node.json -address

  3. Edit node.json: add Peers (e.g. "tls://host:443") and services,
     e.g. Forward: [ { Listen: "22", Target: "127.0.0.1:22" } ]

  4. Run the node (keep node.json private - it holds your key):
       yggnet -config node.json

  5. While it runs, change forwards WITHOUT restarting:
       type in its console:   fwd add 8080 127.0.0.1:8080
       ...or edit node.json and:  kill -HUP <pid>
     Live connections (e.g. your ssh) are never disturbed.

Stopping it: Ctrl-C in its terminal, or 'quit' in its console,
or from anywhere:  pkill -f yggnet
(tip: rename the binary to plain "yggnet" and you can use the
stricter "pkill -x yggnet" too)
NOTE: closing the terminal does NOT stop yggnet - SIGHUP (terminal
hangup) is treated as a config reload, like nginx/sshd. Use tmux or a
systemd --user unit for a managed long-running node.

Offline sanity check (needs no peers, no internet, no root):
  yggnet -selftest

Flags:
`)
		flag.PrintDefaults()
	}
	flag.Parse()

	if !*selftest && !*genconf && !*getaddr && *configPath == "" {
		flag.Usage()
		return
	}

	log := yggnet.NewLogger(os.Stdout, parseLevel(*loglevel))

	switch {
	case *selftest:
		if err := yggnet.SelfTest(log); err != nil {
			fmt.Fprintln(os.Stderr, "selftest FAILED:", err)
			os.Exit(1)
		}
		return

	case *genconf:
		if err := genConfig(*configPath); err != nil {
			fmt.Fprintln(os.Stderr, "genconf failed:", err)
			os.Exit(1)
		}
		return

	case *getaddr:
		cfg, err := mustLoadConfig(*configPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		priv, err := cfg.PrivateKeyBytes()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		pub := priv.Public().(ed25519.PublicKey)
		addr := address.AddrForKey(pub)
		fmt.Println(net.IP(addr[:]).String())
		return
	}

	cfg, err := mustLoadConfig(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		flag.Usage()
		os.Exit(1)
	}

	// Refuse to run two nodes with the same identity at once.
	if priv, err := cfg.PrivateKeyBytes(); err == nil {
		pub := priv.Public().(ed25519.PublicKey)
		if err := acquireInstanceLock(pub); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}

	node, err := yggnet.New(cfg, log)
	if err != nil {
		fmt.Fprintln(os.Stderr, "failed to start node:", err)
		os.Exit(1)
	}
	defer node.Close()

	fmt.Println("your ygg address :", node.Address().String())
	fmt.Println("your ygg subnet  :", node.Subnet().String())
	fmt.Println("your public key  :", hex.EncodeToString(node.PublicKey()))

	if len(cfg.Forward) > 0 {
		if err := node.Forward(cfg.Forward); err != nil {
			fmt.Fprintln(os.Stderr, "forwarding failed:", err)
			os.Exit(1)
		}
	}
	if cfg.Socks != nil {
		if err := node.ServeSOCKS(*cfg.Socks); err != nil {
			fmt.Fprintln(os.Stderr, "SOCKS5 proxy failed to start:", err)
			os.Exit(1)
		}
	}
	if len(cfg.Forward) == 0 && cfg.Socks == nil {
		fmt.Println("note: no Forward rules and no Socks configured; running as a routing node only")
	}

	fmt.Println("yggnet running - press Ctrl-C to stop")

	// Zero-listener runtime control: a stdin console (no socket, no
	// port) and SIGHUP config reload. Both leave live connections and
	// forwarders untouched except where told otherwise.
	consoleQuit := make(chan struct{})
	if yggnet.ConsoleSafeStdin() {
		fmt.Println("console: type 'help' for runtime commands (fwd add/rm, status, quit)")
		go func() {
			if node.Console(os.Stdin, os.Stdout) {
				close(consoleQuit)
			}
		}()
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	for {
		select {
		case <-consoleQuit:
			fmt.Println("shutting down (console quit)")
			return
		case s := <-sig:
			if s == syscall.SIGHUP {
				fmt.Println("SIGHUP: reloading forwards from", *configPath)
				newCfg, err := yggnet.LoadConfig(*configPath)
				if err != nil {
					fmt.Fprintln(os.Stderr, "reload failed:", err)
					continue
				}
				if err := node.ReloadForwards(newCfg.Forward); err != nil {
					fmt.Fprintln(os.Stderr, "reload failed:", err)
				}
				continue
			}
			fmt.Println("shutting down")
			return
		}
	}
}

func parseLevel(s string) yggnet.LogLevel {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "error":
		return yggnet.LogError
	case "warn":
		return yggnet.LogWarn
	case "debug":
		return yggnet.LogDebug
	case "trace":
		return yggnet.LogTrace
	default:
		return yggnet.LogInfo
	}
}

func mustLoadConfig(path string) (*yggnet.Config, error) {
	if path == "" {
		return nil, fmt.Errorf("no config file given: use -config (create one with -genconf)")
	}
	return yggnet.LoadConfig(path)
}

func genConfig(path string) error {
	cfg, err := yggnet.NewConfig()
	if err != nil {
		return err
	}
	bs, err := templateConfig(cfg)
	if err != nil {
		return err
	}
	if path == "" {
		os.Stdout.Write(bs)
		return nil
	}
	if err := os.WriteFile(path, bs, 0o600); err != nil {
		return err
	}
	fmt.Println("wrote new config to", path, "- edit it to add peers and services")
	fmt.Println("keep this file private: it contains your node's private key")
	return nil
}

// templateConfig renders a fully commented starter config, validates
// that it parses cleanly, and returns it.
func templateConfig(cfg *yggnet.Config) ([]byte, error) {
	tmpl := fmt.Sprintf(`{
  # yggnet config - a Yggdrasil node that lives entirely in userspace.
  # No root, no TUN device: the ygg address below belongs to THIS
  # PROCESS only, and only the services you configure are reachable.

  # Your ed25519 private key (base64). Keep this file private!
  PrivateKey: %q

  # Alternatively point to a PEM (PKCS#8) key file:
  # PrivateKeyPath: "/home/you/keys/yggnet.pem"

  # Outbound peers, e.g. public yggdrasil peers:
  #   tls://peer.example.net:443
  #   tcp://192.168.1.10:18001
  Peers: [
    # "tls://public.peer.example:443"
  ]

  # Accept inbound peering connections (plain unprivileged TCP here):
  Listen: [
    # "tcp://0.0.0.0:18001"
  ]

  # Private sub-network: only nodes with the same password can reach
  # you, and you can only reach them. Leave empty for public net.
  # GroupPassword: "change-me-shared-with-friends"

  # Only allow inbound peering from these hex public keys (optional):
  # AllowedPublicKeys: [ "hexpubkey1", "hexpubkey2" ]

  # DNS servers on the yggdrasil network (port 53 implied) so that
  # Dial/SOCKS can resolve hostnames through the network (optional):
  # DNS: [ "201::1" ]

  # LAN multicast peer discovery (like the daemon's, still no root):
  # Multicast: [
  #   { Regex: "eth0", Beacon: true, Listen: true }
  # ]

  # Put local services on the yggdrasil network. Listen is a port (or
  # "addr:port") on YOUR ygg address; Target is any local TCP service.
  # Rules can change while running WITHOUT a restart: type
  # "fwd add 8080 127.0.0.1:8080" in yggnet's console, or edit this
  # file and "kill -HUP" the process. Live connections survive both.
  Forward: [
    # { Listen: "22",   Target: "127.0.0.1:22" }    # sshd
    # { Listen: "21",   Target: "127.0.0.1:21" }    # ftp
    # { Listen: "80",   Target: "127.0.0.1:8080" }  # web server
  ]

  # Local SOCKS5 proxy: point curl/browsers/etc at it and they can
  # REACH the yggdrasil network through this process. OFF by default
  # (this is the only local listener yggnet can open); uncomment to
  # enable. Add Username/Password if you bind it wider than localhost.
  # Socks: { Listen: "127.0.0.1:1080" }
}
`, cfg.PrivateKey)

	// Validate the template parses as HJSON before handing it out.
	if _, err := yggnet.ParseConfig([]byte(tmpl)); err != nil {
		return nil, fmt.Errorf("internal: generated template does not parse: %w", err)
	}
	return []byte(tmpl), nil
}
