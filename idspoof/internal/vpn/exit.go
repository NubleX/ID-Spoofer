package vpn

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// ExitPeer is a client allowed to use an exit.
type ExitPeer struct {
	Name      string
	PublicKey [32]byte
	Address   netip.Addr
}

// ExitConf describes an exit: a WireGuard server whose clients reach the
// internet through ordinary connections opened by this process.
type ExitConf struct {
	PrivateKey [32]byte
	Port       int
	MTU        int
	Peers      []ExitPeer
	// AllowPrivate lets clients reach the exit's own machine and its local
	// network. Off by default: an exit is a way to the internet.
	AllowPrivate bool
	// Kernel forwards the clients' packets instead of opening connections for
	// them. It needs root on Linux. A persona then reaches the destination.
	Kernel bool
	// WrapPort takes WireGuard inside QUIC (UDP) and TLS (TCP); 0 is off.
	WrapPort int

	dial DialFunc // tests only
}

// Exit is a running exit.
type Exit struct {
	dev   *device.Device
	flows *flows
	fwd   *forwarder
	wrap  *wrapServer
	Port  int
}

// RunExit starts an exit. It needs no privileges for ports above 1023.
func RunExit(c ExitConf, out Outbound, logf Logf) (*Exit, error) {
	mtu := c.MTU
	if mtu == 0 {
		mtu = defaultMTU
	}
	if c.Port == 0 {
		// Pick the port here: with IPv6 switched off the engine reports a port
		// it chose itself as 0.
		pc, err := net.ListenPacket("udp4", ":0")
		if err != nil {
			return nil, err
		}
		c.Port = pc.LocalAddr().(*net.UDPAddr).Port
		pc.Close()
	}
	dial := c.dial
	if dial == nil {
		dial = out.Dial
	}
	f := newFlows(func(ctx context.Context, network, address string) (net.Conn, error) {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return nil, err
		}
		if !c.AllowPrivate && !public(ap.Addr()) {
			return nil, fmt.Errorf("%s is not a public address", ap.Addr())
		}
		return dial(ctx, network, address)
	}, logf)
	var p tun.Device
	var fwd *forwarder
	var err error
	if c.Kernel {
		p, fwd, err = startForwarder(c, mtu)
	} else {
		p, err = newPipe(mtu, f)
	}
	if err != nil {
		return nil, err
	}
	dev := device.NewDevice(p, conn.NewDefaultBind(), wgLogger(logf))
	e := &Exit{dev: dev, flows: f, fwd: fwd, Port: c.Port}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nlisten_port=%d\nreplace_peers=true\n", hex.EncodeToString(c.PrivateKey[:]), c.Port)
	for _, peer := range c.Peers {
		fmt.Fprintf(&b, "public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/%d\n",
			hex.EncodeToString(peer.PublicKey[:]), peer.Address, peer.Address.BitLen())
	}
	if err := dev.IpcSet(b.String()); err != nil {
		e.Close()
		return nil, fmt.Errorf("configuring the exit: %w", err)
	}
	if err := dev.Up(); err != nil {
		e.Close()
		return nil, fmt.Errorf("listening on UDP port %d: %w", c.Port, err)
	}
	if c.WrapPort != 0 {
		e.wrap = serveWrap(c.PrivateKey, c.WrapPort, c.Port, logf)
	}
	return e, nil
}

// Done is closed when the engine stops.
func (e *Exit) Done() <-chan struct{} { return e.dev.Wait() }

// Close stops the exit and every connection through it.
func (e *Exit) Close() error {
	e.wrap.Close()
	e.fwd.Close()
	e.flows.stop()
	e.dev.Close()
	return nil
}

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
}

// public reports whether an address is on the internet rather than on this
// machine, its network, or in a range that can smuggle one of those in.
func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
