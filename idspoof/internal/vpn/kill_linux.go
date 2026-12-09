package vpn

import (
	"fmt"
	"os/exec"
	"strings"

	"golang.zx2c4.com/wireguard/tun"
)

const killTable = "idspoof_kill"

func systemBlocker() blocker {
	undo := []command{{Args: []string{"nft", "delete", "table", "inet", killTable}}}
	return blocker{undo: undo, on: func(dev tun.Device) (func(), error) {
		name, err := dev.Name()
		if err != nil {
			return nil, err
		}
		// Replace the table in one step, so a block left by a crash has no gap.
		c := command{Args: []string{"nft", "-f", "-"}, In: "table inet " + killTable + "\ndelete table inet " + killTable + "\n" + killRules(name)}
		if err := c.run(); err != nil {
			return nil, err
		}
		return func() { runAll(undo) }, nil
	}}
}

// Blocked reports whether a kill switch is in place.
func Blocked() bool {
	return exec.Command("nft", "list", "table", "inet", killTable).Run() == nil
}

func killRules(dev string) string {
	return fmt.Sprintf(`table inet %[1]s {
	chain output {
		type filter hook output priority filter + 10; policy drop;
		oifname { "lo", "%[2]s" } accept
		jump allowed
		reject with icmpx admin-prohibited
	}
	chain forward {
		type filter hook forward priority filter + 10; policy drop;
		iifname "%[2]s" accept
		oifname "%[2]s" accept
		jump allowed
	}
	chain allowed {
		meta mark { %[3]d, %[6]d } accept
		udp sport { 68, 546 } udp dport { 67, 547 } accept
		icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept
		meta l4proto { tcp, udp } th dport 53 drop
		ip daddr { %[4]s, 224.0.0.0/4, 255.255.255.255 } accept
		ip6 daddr { %[5]s, ff00::/8 } accept
	}
}
`, killTable, dev, markOut, strings.Join(localNets4, ", "), strings.Join(localNets6, ", "), markDNS)
}
