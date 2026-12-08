package vpn

import (
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// With WireGuard in full mode, the system's own packets can go to the server
// as they are instead of being taken apart and rebuilt. That is faster, lets
// ping and traceroute work, and lets a persona reach the other end.
//
// Two users share one WireGuard address: the system, and this process (SOCKS
// port, DNS, side networks), whose packets come from a network stack of their
// own. shared sits between them and the engine and sorts the replies.

type flowKey struct {
	proto byte
	port  uint16 // on our side
	peer  netip.AddrPort
}

type flowUse struct {
	last int64 // Unix seconds
	own  bool  // belongs to this process
}

const (
	udpMemory = 180  // seconds an unanswered UDP flow stays open
	tcpMemory = 7200 // seconds an idle connection of this process is kept
	maxMemory = 65536
)

// rewriter changes packets on their way out; see netident.Rewriter.
type rewriter interface{ Outgoing([]byte) []byte }

type shared struct {
	own        tun.Device // the stack of this process
	wg4, wg6   netip.Addr // our addresses on the server; invalid if none
	persona    rewriter   // may be nil
	system     atomic.Pointer[tunWriter]
	out        chan []byte
	events     chan tun.Event
	mtu        int
	closed     chan struct{}
	once       sync.Once
	mu         sync.Mutex
	flows      map[flowKey]flowUse
	lastPruned int64
}

// tunWriter is where packets for the system go.
type tunWriter struct{ tun.Device }

func newShared(own tun.Device, addrs []netip.Prefix, mtu int, persona rewriter) *shared {
	s := &shared{own: own, persona: persona, mtu: mtu, out: make(chan []byte, 1024), events: make(chan tun.Event, 1),
		closed: make(chan struct{}), flows: map[flowKey]flowUse{}}
	for _, p := range addrs {
		if a := p.Addr(); a.Is4() && !s.wg4.IsValid() {
			s.wg4 = a
		} else if a.Is6() && !s.wg6.IsValid() {
			s.wg6 = a
		}
	}
	s.events <- tun.EventUp
	go s.pumpOwn()
	return s
}

// remember notes a flow and returns false when there is no room.
func (s *shared) remember(p *packet, own bool) bool {
	now := time.Now().Unix()
	k := flowKey{p.proto, p.sport, netip.AddrPortFrom(p.dst, p.dport)}
	s.mu.Lock()
	defer s.mu.Unlock()
	if now-s.lastPruned > 60 || len(s.flows) >= maxMemory && now != s.lastPruned {
		s.lastPruned = now
		for k, u := range s.flows {
			limit := int64(udpMemory)
			if k.proto == protoTCP {
				limit = tcpMemory
			}
			if now-u.last > limit {
				delete(s.flows, k)
			}
		}
	}
	if _, ok := s.flows[k]; !ok && len(s.flows) >= maxMemory {
		return false
	}
	s.flows[k] = flowUse{now, own}
	return true
}

func (s *shared) recall(proto byte, port uint16, peer netip.AddrPort) (flowUse, bool) {
	k := flowKey{proto, port, peer}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.flows[k]
	if ok {
		u.last = time.Now().Unix()
		s.flows[k] = u
	}
	return u, ok
}

func (s *shared) push(b []byte) {
	select {
	case s.out <- b:
	case <-s.closed:
	}
}

// pumpOwn moves packets of this process towards the server.
func (s *shared) pumpOwn() {
	bufs, sizes := [][]byte{make([]byte, 65535)}, []int{0}
	for {
		n, err := s.own.Read(bufs, sizes, 0)
		if err != nil {
			return
		}
		if n == 0 || sizes[0] == 0 {
			continue
		}
		b := append([]byte(nil), bufs[0][:sizes[0]]...)
		if p, ok := inspect(b); ok && p.l4 != 0 && (p.proto == protoTCP || p.proto == protoUDP) {
			s.remember(&p, true)
		}
		s.push(b)
	}
}

// carries reports whether a packet of the system can go out as it is.
func (s *shared) carries(p *packet) bool {
	if !goesOut(p.dst) || fakeNet.Contains(p.dst) {
		return false
	}
	switch {
	case p.src == tunAddr4:
		if !s.wg4.IsValid() {
			return false
		}
	case p.src == tunAddr6:
		if !s.wg6.IsValid() {
			return false
		}
	default: // containers, or a program tied to another address
		return false
	}
	switch p.proto {
	case protoTCP, protoUDP:
		return p.dport != 53
	case protoICMP, protoICMPv6:
		return true
	}
	return false
}

// send takes a packet of the system that carries said yes to. b is not kept.
func (s *shared) send(p *packet) {
	if p.proto == protoUDP && p.l4 != 0 && !s.remember(p, false) {
		return
	}
	if p.src.Is4() {
		p.replace(true, s.wg4)
	} else {
		p.replace(true, s.wg6)
	}
	b := p.b
	if s.persona != nil {
		b = s.persona.Outgoing(b)
	}
	s.push(append([]byte(nil), b...))
}

// receive decides where a packet from the server belongs.
func (s *shared) receive(b []byte) (own, system bool) {
	p, ok := inspect(b)
	if !ok {
		return false, false
	}
	to := tunAddr4
	if p.dst.Is6() {
		to = tunAddr6
	}
	if !p.dst.IsValid() || p.dst != s.wg4 && p.dst != s.wg6 {
		return false, false
	}
	if inner, isErr := p.icmpError(); isErr {
		if q, ok := inspect(inner); ok && q.l4 != 0 {
			if u, ok := s.recall(q.proto, q.sport, netip.AddrPortFrom(q.dst, q.dport)); ok && u.own {
				return true, false
			}
		}
		p.fixQuoted(inner, p.dst, to)
		p.replace(false, to)
		return false, true
	}
	if p.l4 != 0 {
		switch p.proto {
		case protoTCP, protoUDP:
			u, known := s.recall(p.proto, p.dport, netip.AddrPortFrom(p.src, p.sport))
			if known && u.own {
				return true, false
			}
			// The far side must not open connections to this machine.
			if p.proto == protoUDP && !known {
				return false, false
			}
			const syn, ack = 0x02, 0x10
			if p.proto == protoTCP && (len(b) < p.l4+20 || b[p.l4+13]&(syn|ack) == syn) {
				return false, false
			}
		case protoICMP:
			if len(b) <= p.l4 || b[p.l4] != 0 { // only echo replies
				return false, false
			}
		case protoICMPv6:
			if len(b) <= p.l4 || b[p.l4] != 129 {
				return false, false
			}
		default:
			return false, false
		}
	}
	p.replace(false, to)
	return false, true
}

// The engine sees shared as its packet device.

func (s *shared) File() *os.File           { return nil }
func (s *shared) Name() (string, error)    { return "idspoof", nil }
func (s *shared) MTU() (int, error)        { return s.mtu, nil }
func (s *shared) Events() <-chan tun.Event { return s.events }
func (s *shared) BatchSize() int           { return 64 }

func (s *shared) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n := 0
	put := func(b []byte) {
		sizes[n] = copy(bufs[n][offset:], b)
		n++
	}
	select {
	case b := <-s.out:
		put(b)
	case <-s.closed:
		return 0, os.ErrClosed
	}
	for n < len(bufs) {
		select {
		case b := <-s.out:
			put(b)
		default:
			return n, nil
		}
	}
	return n, nil
}

func (s *shared) Write(bufs [][]byte, offset int) (int, error) {
	var system [][]byte
	for _, b := range bufs {
		if len(b) <= offset {
			continue
		}
		own, sys := s.receive(b[offset:])
		if own {
			s.own.Write([][]byte{b}, offset)
		} else if sys {
			system = append(system, b)
		}
	}
	if w := s.system.Load(); w != nil && len(system) > 0 {
		for n := w.BatchSize(); len(system) > 0; {
			k := min(n, len(system))
			w.Write(system[:k], offset)
			system = system[k:]
		}
	}
	return len(bufs), nil
}

func (s *shared) Close() error {
	s.once.Do(func() {
		close(s.closed)
		close(s.events)
		s.own.Close()
	})
	return nil
}
