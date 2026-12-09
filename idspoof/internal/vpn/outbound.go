package vpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

// Outbound is how a link reaches its own server. The zero value uses ordinary
// connections. In full mode Control makes each socket bypass the tunnel, or
// the tunnel would try to run inside itself.
type Outbound struct {
	Control func(network, address string, c syscall.RawConn) error
	// Mark is the same thing for the WireGuard engine on Linux.
	Mark uint32
	// names remembers server addresses. Once the tunnel is up the system's
	// DNS goes through it, which is no use for finding the tunnel's server.
	names *nameCache
	// uplink names the network card in use, where Control depends on it.
	uplink func() string
	// through carries every connection inside another link: a chain.
	through    DialFunc
	throughUDP bool // whether that link carries UDP
}

type nameCache struct {
	mu sync.Mutex
	m  map[string][]netip.Addr
}

func newNameCache() *nameCache { return &nameCache{m: map[string][]netip.Addr{}} }

// Bypasses reports whether connections avoid a tunnel.
func (o Outbound) Bypasses() bool { return o.Control != nil || o.through != nil }

func (o Outbound) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	r := net.DefaultResolver
	c := ctx
	if o.Bypasses() {
		r = &net.Resolver{PreferGo: true, Dial: (&net.Dialer{Control: o.Control}).DialContext}
		var cancel func()
		c, cancel = context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
	}
	addrs, err := r.LookupNetIP(c, "ip", host)
	if err != nil && o.Bypasses() && ctx.Err() == nil {
		// Before the tunnel is up the system's own resolver still works, and
		// it knows more than the plain one above (a local DNS service, say).
		c, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		if a, e := net.DefaultResolver.LookupNetIP(c, "ip", host); e == nil {
			addrs, err = a, nil
		}
	}
	if err != nil && o.Bypasses() && ctx.Err() == nil {
		// A kill switch may block the system's resolver. Ask Quad9 ourselves.
		spec, _ := parseDNS("")
		if a, e := newResolver(spec, o.Dial, nil, nil).lookup4(ctx, host); e == nil {
			addrs, err = []netip.Addr{a}, nil
		}
	}
	if o.names != nil {
		o.names.mu.Lock()
		defer o.names.mu.Unlock()
		if err == nil {
			o.names.m[host] = addrs
		} else if known := o.names.m[host]; known != nil {
			addrs, err = known, nil
		}
	}
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%s has no address", host)
	}
	// IPv4 first: it works on machines where IPv6 is switched off.
	out := make([]netip.Addr, len(addrs))
	for i, a := range addrs {
		out[i] = a.Unmap()
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Is4() && !out[j].Is4() })
	return out, nil
}

// Dial opens a connection to a server outside the tunnel.
func (o Outbound) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if o.through != nil {
		return o.through(ctx, network, address) // the name is resolved on the far side
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addrs, err := o.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Control: o.Control}
	var errs []error
	for i, a := range addrs {
		c, cancel := ctx, func() {}
		if i < len(addrs)-1 { // leave time for the next address
			c, cancel = context.WithTimeout(ctx, 5*time.Second)
		}
		nc, err := d.DialContext(c, network, net.JoinHostPort(a.String(), port))
		cancel()
		if err == nil {
			return nc, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}

// bind returns the socket layer for the WireGuard engine.
func (o Outbound) bind() conn.Bind {
	if o.Control == nil || o.Mark != 0 {
		return conn.NewDefaultBind()
	}
	return &plainBind{control: o.Control}
}

// plainBind is a WireGuard socket layer that can be tied to one network
// interface, which the engine's own cannot do on macOS.
type plainBind struct {
	control func(network, address string, c syscall.RawConn) error

	mu     sync.Mutex
	v4, v6 *net.UDPConn
}

type plainEndpoint netip.AddrPort

func (e plainEndpoint) ClearSrc()           {}
func (e plainEndpoint) SrcToString() string { return "" }
func (e plainEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e plainEndpoint) DstIP() netip.Addr   { return netip.AddrPort(e).Addr() }
func (e plainEndpoint) DstToString() string { return netip.AddrPort(e).String() }
func (e plainEndpoint) DstToBytes() []byte  { b, _ := netip.AddrPort(e).MarshalBinary(); return b }

func (b *plainBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	return plainEndpoint(ap), err
}

func (b *plainBind) SetMark(uint32) error { return nil }
func (b *plainBind) BatchSize() int       { return 1 }

func (b *plainBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.v4 != nil || b.v6 != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	lc := net.ListenConfig{Control: b.control}
	listen := func(network string) (*net.UDPConn, error) {
		pc, err := lc.ListenPacket(context.Background(), network, ":"+strconv.Itoa(int(port)))
		if err != nil {
			return nil, err
		}
		u := pc.(*net.UDPConn)
		// The system's small default loses packets when many arrive at once.
		// It may allow less than we ask for, so take what it gives.
		for _, set := range []func(int) error{u.SetReadBuffer, u.SetWriteBuffer} {
			for size := 4 << 20; size >= 256<<10 && set(size) != nil; size /= 2 {
			}
		}
		return u, nil
	}
	var err4, err6 error
	var fns []conn.ReceiveFunc
	if b.v4, err4 = listen("udp4"); err4 == nil {
		port = uint16(b.v4.LocalAddr().(*net.UDPAddr).Port)
		fns = append(fns, receive(b.v4))
	}
	if b.v6, err6 = listen("udp6"); err6 == nil {
		port = uint16(b.v6.LocalAddr().(*net.UDPAddr).Port)
		fns = append(fns, receive(b.v6))
	}
	if len(fns) == 0 {
		return nil, 0, errors.Join(err4, err6)
	}
	return fns, port, nil
}

func receive(c *net.UDPConn) conn.ReceiveFunc {
	return func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, from, err := c.ReadFromUDPAddrPort(bufs[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = plainEndpoint(netip.AddrPortFrom(from.Addr().Unmap(), from.Port()))
		return 1, nil
	}
}

func (b *plainBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range []**net.UDPConn{&b.v4, &b.v6} {
		if *c != nil {
			(*c).Close()
			*c = nil
		}
	}
	return nil
}

func (b *plainBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	to, ok := ep.(plainEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	c := b.v4
	if to.DstIP().Is6() {
		c = b.v6
	}
	b.mu.Unlock()
	if c == nil {
		return syscall.EAFNOSUPPORT
	}
	for _, p := range bufs {
		if _, err := c.WriteToUDPAddrPort(p, netip.AddrPort(to)); err != nil {
			return err
		}
	}
	return nil
}
