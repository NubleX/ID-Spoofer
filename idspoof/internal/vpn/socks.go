package vpn

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/transport/socks5"
)

// SocksServer is the local SOCKS5 port of proxy mode. It answers CONNECT and
// UDP ASSOCIATE, and passes names on unresolved.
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
	switch req[1] {
	case 1:
	case 3:
		s.associate(c)
		return
	default:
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

// UDP association limits.
const (
	udpPeers     = 256
	socksUDPIdle = 2 * time.Minute
)

// associate carries the UDP of one client for as long as its TCP connection
// stays open (RFC 1928, section 7). Only the program that asked may use it.
func (s *SocksServer) associate(c net.Conn) {
	pc, err := net.ListenPacket("udp", net.JoinHostPort(c.LocalAddr().(*net.TCPAddr).IP.String(), "0"))
	if err != nil {
		c.Write([]byte{5, repFailed, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer pc.Close()
	roomy(pc)
	b := append([]byte{5, repOK, 0}, socks5.ParseAddr(pc.LocalAddr())...)
	if _, err := c.Write(b); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	go func() { // the association ends with its TCP connection
		io.Copy(io.Discard, c)
		cancel()
		pc.Close()
	}()
	owner := c.RemoteAddr().(*net.TCPAddr).IP
	var mu sync.Mutex
	var client net.Addr
	peers := map[string]net.Conn{}
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		u, ok := from.(*net.UDPAddr)
		if !ok || !u.IP.Equal(owner) {
			continue
		}
		mu.Lock()
		if client == nil {
			client = from
		}
		mine := client.String() == from.String()
		mu.Unlock()
		if !mine {
			continue
		}
		to, payload, err := socks5.DecodeUDPPacket(buf[:n])
		if err != nil || buf[2] != 0 { // fragments are not supported, as is common
			continue
		}
		key := to.String()
		mu.Lock()
		far := peers[key]
		full := len(peers) >= udpPeers
		mu.Unlock()
		if far == nil {
			if full {
				continue
			}
			dctx, dcancel := context.WithTimeout(ctx, dialTimeout)
			far, err = s.dial(dctx, "udp", key)
			dcancel()
			if err != nil {
				continue
			}
			mu.Lock()
			peers[key] = far
			mu.Unlock()
			go func(far net.Conn, to socks5.Addr) {
				defer func() {
					far.Close()
					mu.Lock()
					delete(peers, to.String())
					mu.Unlock()
				}()
				stop := context.AfterFunc(ctx, func() { far.Close() })
				defer stop()
				rb := make([]byte, 65535)
				for {
					far.SetReadDeadline(time.Now().Add(socksUDPIdle))
					m, err := far.Read(rb)
					if err != nil {
						return
					}
					if pkt, err := socks5.EncodeUDPPacket(to, rb[:m]); err == nil {
						pc.WriteTo(pkt, from)
					}
				}
			}(far, append(socks5.Addr(nil), to...))
		}
		far.Write(payload)
	}
}
