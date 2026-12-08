package vpn

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/transport/socks5"
)

// SocksServer is the local SOCKS5 port of proxy mode. It answers CONNECT only
// and passes names on unresolved.
type SocksServer struct {
	l    net.Listener
	dial DialFunc
	slot chan struct{}
	ctx  context.Context
	stop context.CancelFunc
}

// ServeSocks listens on addr, which must be a loopback address: the port has
// no password.
func ServeSocks(addr string, dial DialFunc) (*SocksServer, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, errors.New("the SOCKS port must listen on a loopback address such as 127.0.0.1:11080")
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	ctx, stop := context.WithCancel(context.Background())
	s := &SocksServer{l: l, dial: dial, slot: make(chan struct{}, maxFlows), ctx: ctx, stop: stop}
	go s.accept()
	return s, nil
}

// Addr is the address in use.
func (s *SocksServer) Addr() string { return s.l.Addr().String() }

// Close stops listening and ends every connection.
func (s *SocksServer) Close() error {
	s.stop()
	return s.l.Close()
}

func (s *SocksServer) accept() {
	for {
		c, err := s.l.Accept()
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case s.slot <- struct{}{}:
			go func() {
				defer func() { <-s.slot }()
				defer c.Close()
				s.serve(c)
			}()
		default:
			c.Close()
		}
	}
}

// SOCKS5 reply codes (RFC 1928).
const (
	repOK          = 0
	repFailed      = 1
	repUnreachable = 4
	repNoCommand   = 7
)

func (s *SocksServer) serve(c net.Conn) {
	c.SetDeadline(time.Now().Add(10 * time.Second))
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 5 {
		return
	}
	if _, err := io.ReadFull(c, make([]byte, hdr[1])); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 3)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 5 {
		return
	}
	addr, err := socks5.ReadAddr(c, make([]byte, socks5.MaxAddrLen))
	if err != nil {
		return
	}
	reply := func(code byte) { c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }
	if req[1] != 1 {
		reply(repNoCommand)
		return
	}
	c.SetDeadline(time.Time{}) // connecting may take longer than the greeting
	ctx, cancel := context.WithTimeout(s.ctx, dialTimeout)
	far, err := s.dial(ctx, "tcp", addr.String())
	cancel()
	if err != nil {
		reply(repUnreachable)
		return
	}
	defer far.Close()
	reply(repOK)
	stop := context.AfterFunc(s.ctx, func() { c.Close(); far.Close() })
	defer stop()
	relay(c, far)
}
