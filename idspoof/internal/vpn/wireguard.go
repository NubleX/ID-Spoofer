package vpn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	stop      []io.Closer // relays
	wrap      string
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

// carried remembers per server how WireGuard got through last time.
var carried sync.Map

// wraps lists how WireGuard may reach its servers, best first.
func (c *WGConf) wraps(e Env) ([]string, error) {
	offered := len(c.Peers) > 0
	for _, p := range c.Peers {
		offered = offered && p.Wrap != nil
	}
	tcpOnly := e.Out.through != nil && !e.Out.throughUDP
	switch {
	case e.Wrap == WrapUDP || e.Wrap == "" && !offered:
		if tcpOnly {
			return nil, errors.New("the connection before it carries TCP only, and this WireGuard server takes UDP only; an exit of this version also takes it inside TLS")
		}
		return []string{WrapUDP}, nil
	case e.Wrap != "":
		if !offered {
			return nil, fmt.Errorf("this WireGuard server does not take it inside %s: only an exit of ID-Spoofer 2.0.9 or later does", e.Wrap)
		}
		if e.Wrap == WrapQUIC && tcpOnly {
			return nil, errors.New("QUIC needs UDP, and the connection before it carries TCP only")
		}
		return []string{e.Wrap}, nil
	case tcpOnly:
		return []string{WrapTLS}, nil
	}
	all := []string{WrapUDP, WrapQUIC, WrapTLS}
	if last, ok := carried.Load(c.Peers[0].Endpoint); ok {
		for i, w := range all {
			if w == last {
				all = append([]string{w}, append(all[:i:i], all[i+1:]...)...)
			}
		}
	}
	return all, nil
}

func dialWG(ctx context.Context, c *WGConf, e Env) (Link, error) {
	wraps, err := c.wraps(e)
	if err != nil {
		return nil, err
	}
	var errs []error
	for i, w := range wraps {
		try := ctx
		cancel := func() {}
		if i < len(wraps)-1 {
			try, cancel = context.WithTimeout(ctx, 9*time.Second)
		}
		l, err := dialWGOnce(try, c, e, w)
		cancel()
		if err == nil {
			carried.Store(c.Peers[0].Endpoint, w)
			if w != WrapUDP {
				e.Logf("WireGuard inside %s", strings.ToUpper(w))
			}
			return l, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		errs = append(errs, fmt.Errorf("%s: %w", w, err))
	}
	if len(errs) == 1 {
		return nil, errors.Unwrap(errs[0])
	}
	return nil, errors.Join(errs...)
}

// relayed points the engine at a local relay per server, which carries its
// datagrams through another link or wrapped in QUIC or TLS.
func relayed(c *WGConf, out Outbound, w string) (*WGConf, []io.Closer, func() error, error) {
	cp := *c
	cp.Peers = append([]WGPeer(nil), c.Peers...)
	var stop []io.Closer
	var last atomic.Pointer[error]
	for i, p := range cp.Peers {
		if p.Endpoint == "" {
			continue
		}
		host, _, _ := net.SplitHostPort(p.Endpoint)
		ep, wrap := p.Endpoint, p.Wrap
		dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
			defer cancel()
			var nc net.Conn
			var err error
			switch w {
			case WrapQUIC:
				nc, err = dialWrapQUIC(ctx, host, *wrap, out)
			case WrapTLS:
				nc, err = dialWrapTLS(ctx, host, *wrap, out)
			default:
				nc, err = out.Dial(ctx, "udp", ep)
			}
			if err != nil {
				last.Store(&err)
			}
			return nc, err
		}
		r, err := relayDatagrams(ep, dial)
		if err != nil {
			for _, s := range stop {
				s.Close()
			}
			return nil, nil, nil, err
		}
		stop = append(stop, r)
		cp.Peers[i].Endpoint = r.addr()
	}
	why := func() error {
		if e := last.Load(); e != nil {
			return *e
		}
		return nil
	}
	return &cp, stop, why, nil
}

func dialWGOnce(ctx context.Context, c *WGConf, e Env, w string) (Link, error) {
	out := e.Out
	var stop []io.Closer
	why := func() error { return nil }
	if w != WrapUDP || out.through != nil {
		var err error
		if c, stop, why, err = relayed(c, out, w); err != nil {
			return nil, err
		}
		out = Outbound{} // the relays are on this machine
		if e.Out.through != nil {
			cp := *c
			cp.MTU = min(cp.MTU, 1280) // room for the outer connection
			c = &cp
		}
	}
	closeAll := func() {
		for _, s := range stop {
			s.Close()
		}
	}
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
		closeAll()
		return nil, fmt.Errorf("creating the network stack: %w", err)
	}
	var share *shared
	if e.Packets {
		share = newShared(t, c.Addresses, c.MTU, e.persona)
		t = share
	}
	l, err := startWG(ctx, c, t, out, e.Logf)
	if err != nil {
		closeAll()
		if r := why(); r != nil {
			return nil, r
		}
		return nil, err
	}
	l.net, l.share, l.stop, l.wrap = n, share, stop, w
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
	for _, s := range l.stop {
		s.Close()
	}
	return nil
}

// carriedBy says how WireGuard reaches its server.
func (l *wgLink) carriedBy() string { return l.wrap }
