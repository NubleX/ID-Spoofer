package vpn

import (
	"net"
	"net/netip"
)

// TunnelExists reports whether a full tunnel is set up on this machine, also
// one of another user whose state cannot be read.
func TunnelExists() bool {
	addrs, err := net.InterfaceAddrs()
	return err == nil && hasTunnelAddr(addrs)
}

func hasTunnelAddr(addrs []net.Addr) bool {
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr() == tunAddr4 {
			return true
		}
	}
	return false
}
