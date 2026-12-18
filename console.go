package yggnet

// Runtime control WITHOUT any listener: a line-based console reading
// commands from a pipe or the terminal (stdin), and SIGHUP-driven
// config reload (see Node.ReloadForwards). No socket, no port, nothing
// that shows up in netstat or is reachable from the network.

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// Console runs a line-based control loop reading commands from r
// (typically os.Stdin) and writing responses to w. It returns true if
// the user asked to quit the node.
//
// Commands:
//
//	fwd                       list active forwarders
//	fwd add LISTEN TARGET     forward LISTEN on the ygg address to TARGET
//	fwd rm LISTEN             stop forwarding LISTEN (live connections continue)
//	status                    address, subnet, public key, forward count
//	help                      show commands
//	quit                      shut the node down
//
// Lines beginning with '#' are ignored, so config-ish snippets can be
// piped in harmlessly. When r reaches EOF the console simply ends and
// the node keeps running.
func (n *Node) Console(r io.Reader, w io.Writer) (quit bool) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(strings.TrimSpace(sc.Text()))
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "fwd", "forward":
			switch {
			case len(f) == 1 || (len(f) == 2 && isAny(f[1], "list", "ls")):
				for _, rule := range n.Forwards() {
					fmt.Fprintf(w, "%s -> %s\n", rule.Listen, rule.Target)
				}
			case len(f) == 4 && isAny(f[1], "add", "new"):
				if err := n.AddForward(ForwardRule{Listen: f[2], Target: f[3]}); err != nil {
					fmt.Fprintf(w, "error: %v\n", err)
				} else {
					fmt.Fprintln(w, "ok")
				}
			case len(f) == 3 && isAny(f[1], "rm", "del", "remove"):
				if err := n.RemoveForward(f[2]); err != nil {
					fmt.Fprintf(w, "error: %v\n", err)
				} else {
					fmt.Fprintln(w, "ok")
				}
			default:
				fmt.Fprintln(w, "usage: fwd | fwd add LISTEN TARGET | fwd rm LISTEN")
			}
		case "status":
			fmt.Fprintf(w, "address : %s\n", n.addr)
			fmt.Fprintf(w, "subnet  : %s\n", n.subnet)
			fmt.Fprintf(w, "pubkey  : %x\n", n.PublicKey())
			fmt.Fprintf(w, "forwards: %d\n", len(n.Forwards()))
		case "help":
			fmt.Fprintln(w, "commands:")
			fmt.Fprintln(w, "  fwd                        list active forwarders")
			fmt.Fprintln(w, "  fwd add LISTEN TARGET      forward a port on the ygg address")
			fmt.Fprintln(w, "  fwd rm LISTEN              stop forwarding (live connections continue)")
			fmt.Fprintln(w, "  status                     node summary")
			fmt.Fprintln(w, "  quit                       shut the node down")
		case "quit", "exit":
			return true
		default:
			fmt.Fprintf(w, "unknown command %q (try help)\n", f[0])
		}
	}
	return false
}

// ConsoleSafeStdin reports whether it is safe for the CLI to run the
// stdin console: stdin must be a pipe/file, or the process must be in
// the foreground of its terminal. (A backgrounded process reading a
// terminal would be suspended with SIGTTIN on unix, so the console is
// skipped in that case.)
func ConsoleSafeStdin() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	if fi.Mode()&os.ModeCharDevice == 0 {
		return true // pipe or regular file: always safe
	}
	return stdinForeground()
}

func isAny(s string, opts ...string) bool {
	ls := strings.ToLower(s)
	for _, o := range opts {
		if ls == o {
			return true
		}
	}
	return false
}
