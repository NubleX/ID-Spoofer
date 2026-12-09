package vpn

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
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
	r := readRoutes(string(out))
	if r.halved && !r.scoped { // the machine changed networks
		if c, ok := scopeRoute(r); ok {
			c.run()
		}
	}
	i, err := net.InterfaceByName(r.card)
	if err != nil {
		return "", 0, 0
	}
	return r.card, i.Index, i.Index
}

// routeNotes lists the routes added by scopeRoute. It is emptied at boot.
const routeNotes = "/var/run/idspoof.routes"

// scopeRoute adds a second default route that only counts for sockets tied to
// the card, which are ours. Without it they follow the tunnel's routes.
func scopeRoute(r uplinkRoute) (command, bool) {
	if net.ParseIP(r.gateway) == nil || r.card == "" || strings.Trim(r.card, "abcdefghijklmnopqrstuvwxyz0123456789") != "" {
		return command{}, false
	}
	return command{Args: []string{"/bin/sh", "-c", fmt.Sprintf(
		"/sbin/route -q -n add -ifscope %[1]s -inet default %[2]s && echo %[1]s %[2]s >>%[3]s", r.card, r.gateway, routeNotes)}}, true
}

var serviceRe = regexp.MustCompile(`PrimaryService : ([0-9A-Za-z-]+)`)

func scutil(script string) string {
	cmd := exec.Command("/usr/sbin/scutil")
	cmd.Stdin = strings.NewReader(script + "\nquit\n")
	out, _ := cmd.Output()
	return string(out)
}

func systemSetup(dev string, mtu int) (setup, error) {
	var s setup
	up := func(may bool, line string) {
		s.up = append(s.up, command{Args: strings.Fields(line), MayFail: may})
	}
	up(false, fmt.Sprintf("/sbin/ifconfig %s inet %s %s netmask 255.255.255.255 mtu %d up", dev, tunAddr4, tunAddr4, mtu))
	up(true, fmt.Sprintf("/sbin/ifconfig %s inet6 %s prefixlen 128", dev, tunAddr6))
	if out, err := exec.Command("/usr/sbin/netstat", "-rn", "-f", "inet").Output(); err == nil {
		if r := readRoutes(string(out)); !r.scoped {
			if c, ok := scopeRoute(r); ok {
				s.up = append(s.up, c)
			}
		}
	}
	// Two halves are more specific than the default route, which stays.
	for _, n := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		up(false, "/sbin/route -q -n add -inet "+n+" -interface "+dev)
		s.down = append(s.down, command{Args: strings.Fields("/sbin/route -q -n delete -inet " + n + " -interface " + dev)})
	}
	for _, n := range []string{"::/1", "8000::/1"} {
		up(true, "/sbin/route -q -n add -inet6 "+n+" -interface "+dev)
		s.down = append(s.down, command{Args: strings.Fields("/sbin/route -q -n delete -inet6 " + n + " -interface " + dev)})
	}
	s.down = append(s.down, command{Args: []string{"/bin/sh", "-c",
		"[ -f " + routeNotes + " ] || exit 0; while read -r c g; do /sbin/route -q -n delete -ifscope $c -inet default $g; done <" + routeNotes + "; rm -f " + routeNotes}})

	// The dynamic store lives in memory: a reboot always forgets this. The
	// tunnel must not become the primary service: macOS then no longer takes the
	// router's ARP answers on the real card, and the tunnel loses its own way out.
	// An empty match domain makes this the DNS server for every name.
	const key = "State:/Network/Service/idspoof/DNS"
	s.up = append(s.up, command{Args: []string{"/usr/sbin/scutil"}, In: fmt.Sprintf(`d.init
d.add ServerAddresses * %s
d.add SupplementalMatchDomains * ""
d.add SupplementalMatchOrders * # 1
set %s
quit
`, tunDNS, key)})
	s.down = append(s.down, command{Args: []string{"/usr/sbin/scutil"}, In: "remove " + key + "\nquit\n"})
	// Programs that read /etc/resolv.conf themselves get the server of the real
	// service, so that is replaced too.
	if m := serviceRe.FindStringSubmatch(scutil("show State:/Network/Global/IPv4")); m != nil {
		real := "State:/Network/Service/" + m[1] + "/DNS"
		saved := "State:/idspoof/" + m[1]
		s.down = append(s.down, command{Args: []string{"/bin/sh", "-c", fmt.Sprintf(
			`printf 'show %[1]s\nquit\n' | /usr/sbin/scutil | /usr/bin/grep -q ServerAddresses || exit 0; printf 'get %[1]s\nset %[2]s\nremove %[1]s\nquit\n' | /usr/sbin/scutil`, saved, real)}})
		if strings.Contains(scutil("show "+real), "ServerAddresses") {
			s.up = append(s.up, command{Args: []string{"/usr/sbin/scutil"}, In: fmt.Sprintf(
				"get %s\nset %s\nd.init\nd.add ServerAddresses * %s\nset %s\nquit\n", real, saved, tunDNS, real)})
		}
	}
	flush := []command{
		{Args: []string{"/usr/bin/dscacheutil", "-flushcache"}, MayFail: true},
		{Args: []string{"/usr/bin/killall", "-HUP", "mDNSResponder"}, MayFail: true},
	}
	s.up = append(s.up, flush...)
	s.down = append(s.down, flush...)
	if os.Geteuid() != 0 {
		return s, fmt.Errorf("full mode needs root")
	}
	return s, nil
}
