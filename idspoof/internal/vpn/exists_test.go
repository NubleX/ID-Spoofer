package vpn

import (
	"net"
	"testing"
)

func TestHasTunnelAddr(t *testing.T) {
	addr := func(s string) net.Addr {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		return &net.IPNet{IP: ip, Mask: n.Mask}
	}
	home := addr("192.168.1.5/24")
	if hasTunnelAddr([]net.Addr{home}) {
		t.Error("an ordinary address counts as the tunnel")
	}
	if !hasTunnelAddr([]net.Addr{home, addr("198.18.0.1/32")}) {
		t.Error("the tunnel is not seen")
	}
}
