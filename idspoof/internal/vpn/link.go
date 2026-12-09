// Package vpn connects this machine to the internet through somewhere else:
// a WireGuard server, Tor, I2P, SSH or a proxy.
//
// Every way out is a Link, which can open connections to a name or address.
// On top of a link sit two front ends: a local SOCKS5 port (proxy mode, which
// changes nothing on the system) and a TUN device that carries all traffic
// (full mode).
package vpn

import (
	"context"
	"errors"
	"net"
)

// Link is one working way out.
type Link interface {
	// DialContext opens a connection through the link. network is "tcp" or
	// "udp", address is host:port, and host may be a name: names are resolved
	// on the far side, never by this machine's DNS.
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	// UDP reports whether the link can carry UDP.
	UDP() bool
	// Healthy returns an error when the link has stopped working.
	Healthy() error
	Close() error
}

// ErrNoUDP is returned when UDP is asked of a TCP-only link.
var ErrNoUDP = errors.New("this connection type carries TCP only")

// Logf receives progress lines. They never contain keys or passwords.
type Logf func(format string, args ...any)
