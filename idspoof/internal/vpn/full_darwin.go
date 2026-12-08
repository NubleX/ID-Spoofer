package vpn

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

const tunName = "utun" // macOS picks the number

func tunHint(err error) error { return err }

func tieTo(fd uintptr, index int, six bool) error {
	if six {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, index)
	}
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, index)
}

func findUplink() (name string, i4, i6 int) {
	out, err := exec.Command("/usr/sbin/netstat", "-rn", "-f", "inet").Output()
	if err != nil {
		return "", 0, 0
	}
	name = defaultInterface(string(out))
	i, err := net.InterfaceByName(name)
	if err != nil {
		return "", 0, 0
	}
	return name, i.Index, i.Index
}

func systemSetup(dev string, mtu int) (setup, error) {
	var s setup
	up := func(may bool, line string) {
		s.up = append(s.up, command{Args: strings.Fields(line), MayFail: may})
	}
	up(false, fmt.Sprintf("/sbin/ifconfig %s inet %s %s netmask 255.255.255.255 mtu %d up", dev, tunAddr4, tunAddr4, mtu))
	up(true, fmt.Sprintf("/sbin/ifconfig %s inet6 %s prefixlen 128", dev, tunAddr6))
	// Two halves are more specific than the default route, which stays.
	for _, n := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		up(false, "/sbin/route -q -n add -inet "+n+" -interface "+dev)
		s.down = append(s.down, command{Args: strings.Fields("/sbin/route -q -n delete -inet " + n + " -interface " + dev)})
	}
	for _, n := range []string{"::/1", "8000::/1"} {
		up(true, "/sbin/route -q -n add -inet6 "+n+" -interface "+dev)
		s.down = append(s.down, command{Args: strings.Fields("/sbin/route -q -n delete -inet6 " + n + " -interface " + dev)})
	}
	// The dynamic store lives in memory: a reboot always forgets this.
	const key = "State:/Network/Service/idspoof/"
	s.up = append(s.up, command{Args: []string{"/usr/sbin/scutil"}, In: fmt.Sprintf(`d.init
d.add ServerAddresses * %[1]s
set %[3]sDNS
d.init
d.add OverridePrimary # 1
d.add Addresses * %[2]s
d.add SubnetMasks * 255.255.255.255
d.add InterfaceName %[4]s
d.add Router %[2]s
set %[3]sIPv4
quit
`, tunDNS, tunAddr4, key, dev)})
	flush := []command{
		{Args: []string{"/usr/bin/dscacheutil", "-flushcache"}, MayFail: true},
		{Args: []string{"/usr/bin/killall", "-HUP", "mDNSResponder"}, MayFail: true},
	}
	s.up = append(s.up, flush...)
	s.down = append(s.down, command{Args: []string{"/usr/sbin/scutil"}, In: "remove " + key + "IPv4\nremove " + key + "DNS\nquit\n"})
	s.down = append(s.down, flush...)
	if os.Geteuid() != 0 {
		return s, fmt.Errorf("full mode needs root")
	}
	return s, nil
}
