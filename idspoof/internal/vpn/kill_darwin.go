package vpn

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"golang.zx2c4.com/wireguard/tun"
)

// Apple's own rule set calls every anchor below com.apple, so ours takes part
// without editing /etc/pf.conf.
const (
	pfAnchor = "com.apple/idspoof"
	pfToken  = "/var/run/idspoof.pf" // emptied at boot
)

var tokenRe = regexp.MustCompile(`Token : (\d+)`)

func systemBlocker() blocker {
	undo := []command{{Args: []string{"/bin/sh", "-c",
		"/sbin/pfctl -q -a " + pfAnchor + " -F all; t=$(cat " + pfToken + ") && /sbin/pfctl -q -X \"$t\"; rm -f " + pfToken}}}
	return blocker{undo: undo, on: func(dev tun.Device) (func(), error) {
		name, err := dev.Name()
		if err != nil {
			return nil, err
		}
		if err := (command{Args: []string{"/sbin/pfctl", "-q", "-a", pfAnchor, "-f", "-"}, In: pfRules(name)}).run(); err != nil {
			return nil, err
		}
		if _, err := os.Stat(pfToken); err != nil { // not left over from a crash
			out, err := exec.Command("/sbin/pfctl", "-E").CombinedOutput()
			m := tokenRe.FindSubmatch(out)
			if m == nil {
				runAll(undo)
				return nil, fmt.Errorf("switching on the packet filter: %s %v", firstLine(string(out)), err)
			}
			if err := os.WriteFile(pfToken, m[1], 0o600); err != nil {
				runAll(undo)
				return nil, err
			}
		}
		return func() { runAll(undo) }, nil
	}}
}

// Blocked reports whether a kill switch is in place.
func Blocked() bool {
	out, err := exec.Command("/sbin/pfctl", "-q", "-a", pfAnchor, "-s", "rules").Output()
	return err == nil && strings.Contains(string(out), "block")
}

// pfRules let root's programs out: pf cannot tell this process from others of
// the same account. Without "no state" a pass rule covers only connections that
// begin after it, and the tunnel's own are open already.
func pfRules(dev string) string {
	return fmt.Sprintf(`pass quick on lo0 all no state
pass quick on %s all no state
pass out quick proto udp from any port { 68, 546 } to any port { 67, 547 } no state
pass out quick inet6 proto icmp6 all icmp6-type { routersol, neighbrsol, neighbradv } no state
pass out quick proto { tcp, udp } all user root no state
block return out quick proto { tcp, udp } from any to any port 53
pass out quick to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255, fe80::/10, fc00::/7, ff00::/8 } no state
block return out quick all
`, dev)
}
