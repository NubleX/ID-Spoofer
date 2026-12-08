package vpn

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	tunName = "idspoof0"

	// markOut is on the packets of the tunnel itself, which go out directly.
	// markDNS is on everybody's DNS queries, which go into the tunnel even
	// when they were meant for the router.
	markOut = 0x1d5f01
	markDNS = 0x1d5f02

	routeTable = "51876"
	nftTable   = "idspoof_vpn"
	firstRule  = 30100 // after the user's own rules, before the main table
)

// localNets stay on the local network when there is a route to them. Public
// addresses always take the tunnel, so a router cannot pull traffic out of it
// by handing out extra routes ("TunnelVision").
var (
	localNets4 = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10"}
	localNets6 = []string{"fc00::/7", "fe80::/10"}
)

func bypass() (Outbound, error) {
	return Outbound{Mark: markOut, names: newNameCache(), Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if e := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, markOut) }); e != nil {
			return e
		}
		return err
	}}, nil
}

func tunHint(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w (the tun kernel module is not loaded: modprobe tun)", err)
	}
	return err
}

func systemSetup(dev string, mtu int) (setup, error) {
	for _, p := range []string{"ip", "nft"} {
		if _, err := exec.LookPath(p); err != nil {
			return setup{}, fmt.Errorf("full mode needs the program %s (packages iproute2 and nftables)", p)
		}
	}
	var s setup
	up := func(line string) { s.up = append(s.up, command{Args: strings.Fields(line)}) }
	down := func(line string) { s.down = append(s.down, command{Args: strings.Fields(line)}) }

	families := []string{"-4"}
	if _, err := os.Stat("/proc/net/if_inet6"); err == nil {
		families = append(families, "-6")
	}
	up("ip -4 addr add " + tunAddr4.String() + "/32 dev " + dev)
	// Replies to redirected DNS queries carry the router's address, which a
	// strict check would not expect on this device.
	up("sysctl -q -w net.ipv4.conf." + dev + ".rp_filter=2")
	up(fmt.Sprintf("ip link set dev %s mtu %d up", dev, mtu))

	for _, f := range families {
		nets, src := localNets4, tunAddr4.String()
		if f == "-6" {
			nets, src = localNets6, tunAddr6.String()
			up("sysctl -q -w net.ipv6.conf." + dev + ".disable_ipv6=0")
			up("ip -6 addr add " + src + "/128 dev " + dev + " nodad")
		}
		up("ip " + f + " route add default dev " + dev + " src " + src + " table " + routeTable)
		n := firstRule
		rule := func(body string) {
			up(fmt.Sprintf("ip %s rule add pref %d %s", f, n, body))
			down(fmt.Sprintf("ip %s rule del pref %d", f, n))
			n++
		}
		rule(fmt.Sprintf("fwmark %#x lookup %s", markDNS, routeTable))
		for _, p := range nets {
			rule("to " + p + " lookup main suppress_prefixlength 0")
		}
		if f == "-4" {
			rule("to 224.0.0.0/4 lookup main")
			rule("to 255.255.255.255/32 lookup main")
		} else {
			rule("to ff00::/8 lookup main")
		}
		rule(fmt.Sprintf("not fwmark %#x lookup %s", markOut, routeTable))
	}

	s.up = append(s.up, command{Args: []string{"nft", "-f", "-"}, In: nftRules(dev)})
	down("nft delete table inet " + nftTable)
	// Lets the kernel's source check see the mark, or it drops the answers of
	// our own server where the check is strict.
	const key = "net.ipv4.conf.all.src_valid_mark"
	if b, err := os.ReadFile("/proc/sys/net/ipv4/conf/all/src_valid_mark"); err == nil {
		if old, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && old == 0 {
			up("sysctl -q -w " + key + "=1")
			down("sysctl -q -w " + key + "=0")
		}
	}
	return s, nil
}

// nftRules sends DNS into the tunnel, keeps it from leaving any other way, and
// puts the mark back on answers from our own server.
func nftRules(dev string) string {
	return fmt.Sprintf(`table inet %[1]s {
	chain output {
		type route hook output priority mangle; policy accept;
		meta mark %[3]d return
		oifname "lo" return
		meta l4proto { tcp, udp } th dport 53 meta mark set %[4]d
	}
	chain prerouting {
		type filter hook prerouting priority mangle; policy accept;
		iifname { "lo", "%[2]s" } return
		ct mark %[3]d meta mark set ct mark
		fib daddr type != local meta l4proto { tcp, udp } th dport 53 meta mark set %[4]d
	}
	chain postrouting {
		type filter hook postrouting priority mangle; policy accept;
		oifname { "lo", "%[2]s" } return
		meta mark %[3]d ct mark set meta mark return
		meta l4proto { tcp, udp } th dport 53 counter drop
	}
}
`, nftTable, dev, markOut, markDNS)
}
