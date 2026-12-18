# yggnet

**A Yggdrasil network node that lives entirely inside your program.**

`yggnet` gives a process its own yggdrasil IPv6 address — with no root
privileges, no TUN network interface, and without putting the rest of
your computer on the network. A port scan of the address sees only the
services you deliberately expose, and nothing else.

Think of the difference between installing OpenVPN system-wide versus a
browser extension that tunnels only the browser — except here the
"extension" can also *serve* (ssh, ftp, nginx) and it speaks native
yggdrasil, encrypted end-to-end like the real daemon.

```
┌─ your process ──────────────────────────────────────────────┐
│  yggnet                                                     │
│  ┌────────────────────────────────────────────────────────┐  │
│  │  userspace TCP/IP stack (wireguard-go tun/netstack)   │  │
│  │  your ygg IPv6 lives ONLY here                         │  │
│  ├────────────────────────────────────────────────────────┤  │
│  │  ipv6rwc   (yggdrasil-go: IPv6 packets, addr↔key)      │  │
│  ├────────────────────────────────────────────────────────┤  │
│  │  core      (yggdrasil-go: routing, DHT, sessions)     │  │
│  ├────────────────────────────────────────────────────────┤  │
│  │  ordinary UDP/TCP sockets to your peers (no root)     │  │
│  └────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────┘
        The kernel never sees the ygg address. No TUN. No sudo.
```

## Quick start

## Install

Grab a static binary from the [Releases](../../releases) page
(`yggnet-linux-amd64`, `yggnet-linux-arm64`, `yggnet-darwin-amd64`,
`yggnet-darwin-arm64`, `yggnet-windows-amd64.exe`) — no dependencies,
no root, no installer. Verify with the published `SHA256SUMS`.

Or build from source (Go ≥ 1.26):

```sh
git clone https://github.com/gev0rik/yggnet
cd yggnet
go build -o yggnet ./cmd/yggnet
```

Verify the whole stack offline (two nodes peer over loopback, no
internet, no public peers, no root):

```sh
./yggnet -selftest
```

Create a config with a fresh key:

```sh
./yggnet -genconf -config mynode.json
```

Edit it — add peers, forwarding rules, SOCKS — then run:

```sh
./yggnet -config mynode.json
# your ygg address : 203:2ea1:1a00:d339:d2e8:b935:af6e:9f47
```

## Three ways to use it

### 1. Forward local services (existing daemons need no changes)

```json
Forward: [
  { Listen: "22",  Target: "127.0.0.1:22"  },
  { Listen: "21",  Target: "127.0.0.1:21"  },
  { Listen: "80",  Target: "127.0.0.1:8080" }
]
```

Connections arriving at your ygg address on those ports are relayed to
the local services. sshd/vsftpd/nginx keep running exactly as they are.
Everything else on the ygg address is closed. These listeners live
inside the userspace stack — **they never appear in netstat**.

**Rules can change while running, no restart, no dropped sessions.**
Two zero-listener control channels (see below): a stdin console
(`fwd add 8080 127.0.0.1:8080`) and SIGHUP config reload. Removing a
forward only stops *new* connections; live ones (your ssh session)
continue until they finish naturally.

### 2. Local SOCKS5 outbound (reach ygg from any proxy-aware app)

OFF by default — enable by adding a `Socks` block (this is the only
local listener yggnet can ever open):

```json
Socks: { Listen: "127.0.0.1:1080" }
```

```sh
curl --proxy socks5h://127.0.0.1:1080 http://[203:...peer...]:8080/
```

The proxy dials out through the yggdrasil network — the host itself
still does not join it. Use `socks5h://` so even DNS resolves through
the node. Optional `Username`/`Password` for RFC 1929 auth if you bind
wider than localhost. (TCP CONNECT only; UDP ASSOCIATE is not
implemented yet.)

### 3. As a Go library (in-process listeners and dialers)

```go
node, err := yggnet.New(cfg, yggnet.NewLogger(os.Stdout, yggnet.LogInfo))
defer node.Close()

ln, err := node.ListenTCP(8080) // listens on the node's ygg address
for {
    conn, err := ln.Accept()
    go handle(conn)
}

// dial out through the yggdrasil network:
conn, err := node.Dial("tcp", "[201:...]:8080")
```

Each `yggnet.New` call is a full node with its own key and therefore
its own ygg address — run one process per service identity, or forward
many ports from one.

## Configuration reference (HJSON, comments allowed)

| Field              | Meaning                                                                 |
|--------------------|-------------------------------------------------------------------------|
| `PrivateKey`       | ed25519 private key, base64 (or hex); full 64-byte key or 32-byte seed   |
| `PrivateKeyPath`   | alternative: PEM (PKCS#8) key file, restricted permissions recommended  |
| `Peers`            | outbound peers: `tls://h:p`, `tcp://h:p`, `quic://`, `ws://`, `socks://`|
| `Listen`           | peer listeners for *inbound* peering, e.g. `tcp://0.0.0.0:18001`        |
| `GroupPassword`    | private sub-network: only nodes with the same password exchange traffic |
| `AllowedPublicKeys`| hex pubkeys allowed to peer inbound with you (empty = allow all)        |
| `DNS`              | ygg DNS server addresses (port 53 implied) for hostname resolution      |
| `Multicast`        | LAN multicast discovery, e.g. `{ Regex: "eth0", Beacon: true, Listen: true }` |
| `Forward`          | `{ Listen: "port", Target: "host:port" }` rules (server mode; runtime-changeable) |
| `Socks`            | `{ Listen: "127.0.0.1:1080" }` (client mode; off unless present)        |

About `GroupPassword`: this is the yggdrasil group-password feature,
implemented in the yggdrasil core itself (ironwood encrypted sessions)
— `yggnet` simply passes it through. Nodes with a different password
cannot exchange user traffic with you (and you cannot reach public
nodes either). It does not affect peering/routing, and it does not
change your address. Per-process nodes make this especially useful:
run one service public and another one on a private group, side by
side, on the same machine.

## Runtime control without restarts (zero-listener)

Forward rules are live state, not just config. Two control channels
exist, and neither opens a socket, port, or anything visible to the
network:

**Stdin console** — yggnet accepts commands while running. In a
terminal, just type them; into a background process, pipe them:

```
fwd                        list active forwarders
fwd add LISTEN TARGET      forward a port on the ygg address, right now
fwd rm LISTEN               stop forwarding (live connections continue)
status                     address, subnet, pubkey, forward count
quit                       shut the node down
```

**SIGHUP reload** — edit the config file, then `kill -HUP <pid>`.
The forward list is reconciled with the new file: added rules start,
removed rules stop accepting, unchanged rules and all live connections
are untouched. Nothing restarts.

The library equivalents are `AddForward`, `RemoveForward`, `Forwards`
and `ReloadForwards`.

**Stopping**: Ctrl-C in its terminal, `quit` in the console, or
`pkill -f yggnet` from anywhere (graceful SIGTERM; use `pkill -x yggnet`
if the binary is renamed to plain `yggnet` — note that long file names
like `yggnet-linux-amd64` get truncated by the kernel to 15 chars, so
exact-name matching misses them). Note that *closing the terminal does
not stop yggnet*: the SIGHUP the kernel sends on hangup is treated as a
reload request, exactly as in nginx/sshd. Run long-lived nodes under
`tmux` or a systemd **user** unit (`systemctl --user enable --now
yggnet`) so they are managed and survivable by design rather than by
accident.

Two instances with the same key are refused: the CLI takes an advisory
lock per node identity, so a second `yggnet -config` with the same
private key exits immediately instead of silently fighting your
running node for its sessions.

## What can appear in netstat (and what cannot)

The ygg address, the userspace stack, forward listeners and everything
they serve are invisible to `netstat`/`ss`/wireshark-on-localhost — they
are process-internal. The complete inventory of sockets yggnet can ever
open on the host:

| Socket | When it exists | Avoidable |
|---|---|---|
| `Socks` listener (e.g. 127.0.0.1:1080) | only if `Socks` configured | yes — it is off by default |
| peering `Listen` (e.g. tcp://0.0.0.0:18001) | only if you accept inbound peering | yes — peer outbound instead |
| multicast UDP group join | only if `Multicast` configured | yes |
| outbound peering connections | whenever the node runs | no — that *is* the network |

The last line is the "fully virtualized" mode: a node configured with
outbound `Peers` only, no `Listen`, no `Socks`, no `Multicast`, has
**zero listeners** — netstat shows only ESTABLISHED outbound sockets,
and a capture shows nothing but ordinary TCP/TLS/QUIC packets between
your real host address and your peers. Forwarded services still work
in this mode: ygg traffic flows both ways over links *you* dialed, so
others can reach your forwarded ports through your outbound peering
connection. There is nothing to port-scan on the host, and the console
plus SIGHUP still let you manage it live.

## Security properties



- **Kernel-level isolation**: the ygg address exists only inside the
  process's userspace TCP/IP stack. Other programs on the machine
  cannot reach it (or route through it) — there is no interface at all.
- **Network-level isolation**: only the ports you forward (or
  listeners you create) are open on your ygg address; a port scan of
  the address finds nothing else. This is structural — the userspace
  stack never sees packets for services you did not register.
- **End-to-end crypto**: identical to the yggdrasil daemon (same
  ironwood session encryption, same ed25519-derived addressing). A
  malicious peer only routes opaque encrypted traffic.

Caveats, in the spirit of honesty:

- Throughput is userspace-TCP-stack throughput (gVisor netstack): fine
  for ssh/ftp/web-serving workloads, not kernel-line-rate.
- Like any yggdrasil node, the process participates in DHT routing and
  will relay transit traffic per the network's design.
- The forwarded local service is fully exposed to whoever can reach
  your ygg address — combine with `GroupPassword` if that should not
  be "everyone".
- No authentication on forwarded ports beyond what the target service
  itself provides; `Socks` binds to localhost by default on purpose.

## What this is built on

- [yggdrasil-go](https://github.com/yggdrasil-network/yggdrasil-go)
  (v0.5.15) — `src/core` (routing/DHT/encrypted sessions) and
  `src/ipv6rwc` (IPv6 packet pipe with address↔key mapping), imported
  as an ordinary Go library. No fork: everything here uses upstream's
  published, released API surface.
- [wireguard-go](https://git.zx2c4.com/wireguard-go/) —
  `tun/netstack.CreateNetTUN`: a fake TUN device backed by a full
  in-process TCP/IP stack (gVisor netstack), the same engine WireProxy
  and the WireGuard Windows client use.

The same pattern exists elsewhere: tailscale's `tsnet` embeds a
tailscale node in a program, and WireProxy runs WireGuard without a
TUN. `yggnet` brings that shape to the yggdrasil network.

## Layout

```
node.go      Node: core + ipv6rwc + netstack, packet pumps, API
config.go    HJSON config, key handling (base64/hex/PEM)
forward.go   live forwarder registry: AddForward/RemoveForward/Reload
console.go   zero-listener stdin console (fwd add/rm, status, quit)
socks.go     RFC 1928/1929 SOCKS5 server dialing out through ygg
selftest.go  offline two-node verification (also `go test ./...`)
cmd/yggnet   CLI (genconf, address, selftest, run + console + SIGHUP)
```

## License

MIT for the `yggnet` code (see [LICENSE](LICENSE)). Credit where it is
due: the yggdrasil network itself, the node core and all of its
cryptography come from the yggdrasil-go project (LGPLv3 with a
static-linking exception, which explicitly permits combined works
like this one); the userspace TCP/IP stack comes from wireguard-go /
gVisor (MIT / Apache-2.0). If yggnet is useful to you, the real
gratitude belongs to those projects.

