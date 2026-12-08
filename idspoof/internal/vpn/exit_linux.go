package vpn

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"

	"golang.zx2c4.com/wireguard/tun"
)

const (
	exitDev      = "idspoof-exit"
	exitNftTable = "idspoof_exit"
)

// forwarder lets the kernel route the clients' packets, so they leave as they
// came, with only the address changed.
type forwarder struct{ guard *guard }

func startForwarder(c ExitConf, mtu int) (tun.Device, *forwarder, error) {
	for _, p := range []string{"ip", "nft"} {
		if _, err := exec.LookPath(p); err != nil {
			return nil, nil, fmt.Errorf("forwarding packets needs the program %s (packages iproute2 and nftables)", p)
		}
	}
	dev, err := tun.CreateTUN(exitDev, mtu)
	if err != nil {
		return nil, nil, fmt.Errorf("creating the network device: %w", err)
	}
	s := exitSetup(c, mtu)
	runAll(s.down)
	f := &forwarder{}
	if f.guard, err = startGuard(s.down); err == nil {
		for _, x := range s.up {
			if err = x.run(); err != nil && !x.MayFail {
				break
			}
			err = nil
		}
	}
	if err != nil {
		f.Close()
		dev.Close()
		return nil, nil, err
	}
	return dev, f, nil
}

func (f *forwarder) Close() {
	if f != nil && f.guard != nil {
		f.guard.release()
		f.guard = nil
	}
}

func exitSetup(c ExitConf, mtu int) setup {
	var s setup
	up := func(may bool, line string) {
		s.up = append(s.up, command{Args: strings.Fields(line), MayFail: may})
	}
	down := func(line string) { s.down = append(s.down, command{Args: strings.Fields(line)}) }
	for _, p := range c.Peers {
		if p.Address.Is4() {
			up(false, fmt.Sprintf("ip -4 route replace %s/32 dev %s", p.Address, exitDev))
		}
	}
	s.up = append([]command{{Args: strings.Fields(fmt.Sprintf("ip link set dev %s mtu %d up", exitDev, mtu))}}, s.up...)
	s.up = append(s.up, command{Args: []string{"nft", "-f", "-"}, In: exitRules(c)})
	down("nft delete table ip " + exitNftTable)
	// Docker and ufw drop forwarded packets unless told otherwise. A rule in
	// our own table cannot overrule theirs.
	if out, err := exec.Command("iptables", "-S", "FORWARD").Output(); err == nil && strings.TrimSpace(string(out)) != "-P FORWARD ACCEPT" {
		for _, r := range []string{"-i " + exitDev, "-o " + exitDev} {
			up(true, "iptables -I FORWARD "+r+" -j ACCEPT")
			down("iptables -D FORWARD " + r + " -j ACCEPT")
		}
	}
	const key = "/proc/sys/net/ipv4/ip_forward"
	if b, err := os.ReadFile(key); err == nil && strings.TrimSpace(string(b)) == "0" {
		up(false, "sysctl -q -w net.ipv4.ip_forward=1")
		down("sysctl -q -w net.ipv4.ip_forward=0")
	}
	return s
}

// exitRules let clients reach the internet and nothing else: not this machine,
// not its local network, not each other.
func exitRules(c ExitConf) string {
	var peers, closed []string
	for _, p := range c.Peers {
		if p.Address.Is4() {
			peers = append(peers, p.Address.String())
		}
	}
	if len(peers) == 0 {
		peers = []string{netip.IPv4Unspecified().String()}
	}
	block := ""
	if !c.AllowPrivate {
		closed = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
			"192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3"}
		block = fmt.Sprintf("iifname %q ip daddr { %s } drop", exitDev, strings.Join(closed, ", "))
	}
	input := fmt.Sprintf("iifname %q drop", exitDev)
	if c.AllowPrivate {
		input = ""
	}
	return fmt.Sprintf(`table ip %[1]s {
	chain input {
		type filter hook input priority filter; policy accept;
		%[4]s
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		%[3]s
		iifname != "%[2]s" oifname "%[2]s" ct state != { established, related } drop
	}
	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr { %[5]s } oifname != "%[2]s" masquerade
	}
}
`, exitNftTable, exitDev, block, input, strings.Join(peers, ", "))
}
