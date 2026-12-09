package vpn

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

func init() {
	// A socket opened through another link has no buffers to set, and the
	// library would say so on every connection.
	os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true")
}

func quicConf() *quic.Config {
	return &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 60 * time.Second, KeepAlivePeriod: 20 * time.Second,
		HandshakeIdleTimeout: 10 * time.Second}
}

// quicConn is a net.Conn of whole WireGuard datagrams over QUIC datagrams. A
// datagram larger than the path allows goes in two pieces: the first byte says
// whole (0) or which piece (1, 2), the second which datagram it belongs to.
type quicConn struct {
	c     *quic.Conn
	under io.Closer // the socket, when it is ours

	wmu  sync.Mutex
	next byte
	half map[byte][]byte
}

func (q *quicConn) Write(p []byte) (int, error) {
	q.wmu.Lock()
	defer q.wmu.Unlock()
	err := q.c.SendDatagram(append([]byte{0, 0}, p...))
	var big *quic.DatagramTooLargeError
	if !errors.As(err, &big) {
		if err != nil {
			return 0, err
		}
		return len(p), nil
	}
	max := int(big.MaxDatagramPayloadSize) - 2
	if max < 1 || 2*max < len(p) {
		return 0, err
	}
	q.next++
	cut := (len(p) + 1) / 2
	if err := q.c.SendDatagram(append([]byte{1, q.next}, p[:cut]...)); err != nil {
		return 0, err
	}
	if err := q.c.SendDatagram(append([]byte{2, q.next}, p[cut:]...)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (q *quicConn) Read(p []byte) (int, error) {
	for {
		b, err := q.c.ReceiveDatagram(context.Background())
		if err != nil {
			return 0, err
		}
		if len(b) < 2 {
			continue
		}
		switch b[0] {
		case 0:
			return copy(p, b[2:]), nil
		case 1:
			if q.half == nil || len(q.half) > 16 {
				q.half = map[byte][]byte{}
			}
			q.half[b[1]] = append([]byte(nil), b[2:]...)
		case 2:
			first, ok := q.half[b[1]]
			if !ok {
				continue // its first piece was lost, so the whole is
			}
			delete(q.half, b[1])
			n := copy(p, first)
			return n + copy(p[n:], b[2:]), nil
		}
	}
}

func (q *quicConn) Close() error {
	err := q.c.CloseWithError(0, "")
	if q.under != nil {
		q.under.Close()
	}
	return err
}

func (q *quicConn) LocalAddr() net.Addr                { return q.c.LocalAddr() }
func (q *quicConn) RemoteAddr() net.Addr               { return q.c.RemoteAddr() }
func (q *quicConn) SetDeadline(t time.Time) error      { return nil }
func (q *quicConn) SetReadDeadline(t time.Time) error  { return nil }
func (q *quicConn) SetWriteDeadline(t time.Time) error { return nil }

// connPacket lets QUIC use a UDP connection opened through another link.
type connPacket struct {
	net.Conn
	to net.Addr
}

func (c connPacket) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Conn.Read(p)
	return n, c.to, err
}

func (c connPacket) WriteTo(p []byte, _ net.Addr) (int, error) { return c.Conn.Write(p) }

// dialWrapQUIC reaches an exit's wrapped WireGuard over QUIC.
func dialWrapQUIC(ctx context.Context, host string, w Wrap, out Outbound) (net.Conn, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(w.Port))
	var pc net.PacketConn
	var to net.Addr
	if out.through != nil {
		c, err := out.Dial(ctx, "udp", addr)
		if err != nil {
			return nil, err
		}
		to = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: w.Port} // any: there is one peer
		pc = connPacket{c, to}
	} else {
		ips, err := out.lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		to = &net.UDPAddr{IP: ips[0].AsSlice(), Port: w.Port}
		lc := net.ListenConfig{Control: out.Control}
		if pc, err = lc.ListenPacket(ctx, "udp", ":0"); err != nil {
			return nil, err
		}
	}
	c, err := quic.Dial(ctx, pc, to, clientTLS(w, host, "h3"), quicConf())
	if err != nil {
		pc.Close()
		return nil, fmt.Errorf("QUIC: %w", err)
	}
	return &quicConn{c: c, under: pc}, nil
}

func listenQUIC(port int, cfg *tls.Config, s *wrapServer) (io.Closer, error) {
	l, err := quic.ListenAddr(":"+strconv.Itoa(port), cfg, quicConf())
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := l.Accept(context.Background())
			if err != nil {
				return
			}
			go s.carry(&quicConn{c: c})
		}
	}()
	return l, nil
}
