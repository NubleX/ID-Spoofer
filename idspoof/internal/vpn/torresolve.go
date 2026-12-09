package vpn

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

// Tor resolves names itself, at the exit, through an extension of its SOCKS
// port (RESOLVE, command 0xF0). That needs no DNS server that accepts Tor
// exits, which many refuse.

// errNoSuchName is a name Tor could not resolve.
var errNoSuchName = errors.New("no such name")

func torResolve(ctx context.Context, socks, name string) (netip.Addr, error) {
	if len(name) == 0 || len(name) > 255 {
		return netip.Addr{}, errNoSuchName
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", socks)
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	} else {
		c.SetDeadline(time.Now().Add(dnsTimeout))
	}
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return netip.Addr{}, err
	}
	b := make([]byte, 262)
	if _, err := io.ReadFull(c, b[:2]); err != nil || b[0] != 5 || b[1] != 0 {
		return netip.Addr{}, errors.New("tor refused the SOCKS greeting")
	}
	req := append([]byte{5, 0xF0, 0, 3, byte(len(name))}, name...)
	if _, err := c.Write(append(req, 0, 0)); err != nil {
		return netip.Addr{}, err
	}
	if _, err := io.ReadFull(c, b[:4]); err != nil {
		return netip.Addr{}, err
	}
	switch {
	case b[1] == 4: // host unreachable: the name does not resolve
		return netip.Addr{}, errNoSuchName
	case b[1] != 0:
		return netip.Addr{}, errors.New("tor could not resolve the name")
	}
	switch b[3] {
	case 1:
		if _, err := io.ReadFull(c, b[:6]); err != nil {
			return netip.Addr{}, err
		}
		return netip.AddrFrom4([4]byte(b[:4])), nil
	case 4:
		if _, err := io.ReadFull(c, b[:18]); err != nil {
			return netip.Addr{}, err
		}
		return netip.AddrFrom16([16]byte(b[:16])), nil
	}
	return netip.Addr{}, errors.New("tor gave an answer of unknown kind")
}

// resolveName lets a Tor link resolve names at its exit.
func (l *childLink) resolveName(ctx context.Context, name string) (netip.Addr, error) {
	if !l.resolves {
		return netip.Addr{}, errors.ErrUnsupported
	}
	return torResolve(ctx, l.url.Host, name)
}

func (s *stacked) resolveName(ctx context.Context, name string) (netip.Addr, error) {
	if r, ok := s.Link.(interface {
		resolveName(context.Context, string) (netip.Addr, error)
	}); ok {
		return r.resolveName(ctx, name)
	}
	return netip.Addr{}, errors.ErrUnsupported
}

// resolveName resolves through the current link, if it can.
func (r *Runner) resolveName(ctx context.Context, name string) (netip.Addr, error) {
	r.mu.Lock()
	l := r.link
	r.mu.Unlock()
	if n, ok := l.(interface {
		resolveName(context.Context, string) (netip.Addr, error)
	}); ok {
		return n.resolveName(ctx, name)
	}
	return netip.Addr{}, errors.ErrUnsupported
}
