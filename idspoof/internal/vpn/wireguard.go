package vpn

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Quad9 answers DNS when a profile names no server of its own.
var fallbackDNS = []netip.Addr{netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("149.112.112.112")}

// WireGuard gives up on a session after 180 s without a new handshake.
const wgDead = 185 * time.Second

type wgLink struct {
	dev       *device.Device
	net       *netstack.Net
	share     *shared // full mode: the system uses the tunnel too
	endpoints []netip.AddrPort
}

func wgLogger(logf Logf) *device.Logger {
	return &device.Logger{Verbosef: device.DiscardLogf, Errorf: func(f string, a ...any) { logf("wireguard: "+f, a...) }}
}

func startWG(ctx context.Context, c *WGConf, t tun.Device, out Outbound, logf Logf) (*wgLink, error) {
	conf, eps, err := c.uapi(ctx, out)
	if err != nil {
		t.Close()
		return nil, err
	}
	dev := device.NewDevice(t, out.bind(), wgLogger(logf))
	l := &wgLink{dev: dev, endpoints: eps}
	if err := dev.IpcSet(conf); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configuring WireGuard: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("starting WireGuard: %w", err)
	}
	if len(c.Ignored) > 0 {
		logf("ignored in this config: %s", strings.Join(c.Ignored, ", "))
	}
	if err := l.waitHandshake(ctx); err != nil {
		dev.Close()
		return nil, err
	}
	return l, nil
}

// DialWG connects to a WireGuard server without touching the system: the
// tunnel's network stack lives inside this process.
func DialWG(ctx context.Context, c *WGConf, out Outbound, logf Logf) (Link, error) {
	return dialWG(ctx, c, Env{Out: out, Logf: logf})
}

func dialWG(ctx context.Context, c *WGConf, e Env) (Link, error) {
	dns := c.DNS
	if len(dns) == 0 {
		dns = fallbackDNS
	}
	var local []netip.Addr
	for _, p := range c.Addresses {
		local = append(local, p.Addr())
	}
	t, n, err := netstack.CreateNetTUN(local, dns, c.MTU)
	if err != nil {
		return nil, fmt.Errorf("creating the network stack: %w", err)
	}
	var share *shared
	if e.Packets {
		share = newShared(t, c.Addresses, c.MTU, e.persona)
		t = share
	}
	l, err := startWG(ctx, c, t, e.Out, e.Logf)
	if err != nil {
		return nil, err
	}
	l.net, l.share = n, share
	return l, nil
}

// lastHandshake returns the newest handshake of any peer.
func (l *wgLink) lastHandshake() time.Time {
	s, err := l.dev.IpcGet()
	if err != nil {
		return time.Time{}
	}
	var newest int64
	for _, line := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > newest {
				newest = n
			}
		}
	}
	if newest == 0 {
		return time.Time{}
	}
	return time.Unix(newest, 0)
}

func (l *wgLink) waitHandshake(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for l.lastHandshake().IsZero() {
		select {
		case <-ctx.Done():
			var eps []string
			for _, e := range l.endpoints {
				eps = append(eps, e.String())
			}
			return fmt.Errorf("the WireGuard server %s did not answer: wrong key, server down, or UDP is blocked on this network", strings.Join(eps, ", "))
		case <-time.After(50 * time.Millisecond):
		}
	}
	return nil
}

func (l *wgLink) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return l.net.DialContext(ctx, network, address)
}

func (l *wgLink) UDP() bool { return true }

// packets lets full mode hand over the system's packets.
func (l *wgLink) packets() *shared { return l.share }

func (l *wgLink) Healthy() error {
	select {
	case <-l.dev.Wait():
		return fmt.Errorf("the WireGuard engine stopped")
	default:
	}
	if age := time.Since(l.lastHandshake()); age > wgDead {
		return fmt.Errorf("no answer from the WireGuard server for %s", age.Round(time.Second))
	}
	return nil
}

func (l *wgLink) Close() error {
	l.dev.Close()
	return nil
}
