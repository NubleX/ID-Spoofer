package vpn

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/adapter"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	dialTimeout = 15 * time.Second
	udpIdle     = 60 * time.Second
	// maxFlows bounds memory if something opens connections without end.
	maxFlows = 4096
)

// DialFunc opens the far side of a flow.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// flows terminates every TCP and UDP flow that arrives on a packet device and
// carries it on with dial. This is what lets a process without privileges act
// as a router.
type flows struct {
	dial DialFunc
	// accept decides about a UDP flow before it exists, so a refusal reaches
	// the program at once. nil accepts all.
	accept func(to netip.AddrPort) bool
	// dns serves port 53 itself instead of passing it on. nil passes it on.
	dns  *resolver
	logf Logf
	slot chan struct{}
	ctx  context.Context
	stop context.CancelFunc
}

func newFlows(dial DialFunc, logf Logf) *flows {
	ctx, stop := context.WithCancel(context.Background())
	return &flows{dial: dial, logf: logf, slot: make(chan struct{}, maxFlows), ctx: ctx, stop: stop}
}

func target(id stack.TransportEndpointID) netip.AddrPort {
	a, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	return netip.AddrPortFrom(a.Unmap(), id.LocalPort)
}

// The stack needs a handler at birth; install replaces it.
func (f *flows) HandleTCP(c adapter.TCPConn) { c.Close() }
func (f *flows) HandleUDP(c adapter.UDPConn) { c.Close() }

// install takes over new TCP and UDP flows. A TCP connection is accepted only
// once the far side has answered, so a closed port looks closed and a port
// scan through the tunnel tells the truth.
func (f *flows) install(s *stack.Stack) {
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, maxFlows, func(r *tcp.ForwarderRequest) {
		if !f.take() {
			r.Complete(true)
			return
		}
		defer f.release()
		to := target(r.ID())
		var far net.Conn
		if f.dns == nil || to.Port() != 53 {
			var err error
			if far, err = f.open("tcp", to); err != nil {
				r.Complete(true)
				return
			}
			defer far.Close()
		}
		var wq waiter.Queue
		ep, terr := r.CreateEndpoint(&wq)
		if terr != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		ep.SocketOptions().SetKeepAlive(true)
		near := gonet.NewTCPConn(&wq, ep)
		if far == nil {
			f.dns.serveTCP(near)
			return
		}
		f.join(near, far, relay)
	}).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		to := target(r.ID())
		if f.accept != nil && !f.accept(to) {
			return false
		}
		if !f.take() {
			return false
		}
		var wq waiter.Queue
		ep, terr := r.CreateEndpoint(&wq)
		if terr != nil {
			f.release()
			return false
		}
		go func() {
			defer f.release()
			c := gonet.NewUDPConn(&wq, ep)
			if f.dns != nil && to.Port() == 53 {
				f.dns.serveUDP(c)
				return
			}
			far, err := f.open("udp", to)
			if err != nil {
				c.Close()
				return
			}
			f.join(c, far, relayUDP)
		}()
		return true
	}).HandlePacket)
}

func (f *flows) take() bool {
	select {
	case f.slot <- struct{}{}:
		return true
	default:
		return false
	}
}

func (f *flows) release() { <-f.slot }

func (f *flows) open(network string, to netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(f.ctx, dialTimeout)
	defer cancel()
	return f.dial(ctx, network, to.String())
}

func (f *flows) join(near, far net.Conn, copyBoth func(a, b net.Conn)) {
	defer near.Close()
	defer far.Close()
	stop := context.AfterFunc(f.ctx, func() { near.Close(); far.Close() })
	defer stop()
	copyBoth(near, far)
}

// relay copies both ways and passes on half-closes, so protocols that finish
// one direction first keep working.
func relay(a, b net.Conn) {
	var wg sync.WaitGroup
	one := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok && err == nil {
			cw.CloseWrite()
			return
		}
		dst.Close()
		src.Close()
	}
	wg.Add(2)
	go one(a, b)
	one(b, a)
	wg.Wait()
}

// relayUDP copies datagrams until neither side has sent one for udpIdle.
func relayUDP(a, b net.Conn) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	done := make(chan struct{}, 2)
	one := func(dst, src net.Conn) {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 16<<10)
		for {
			src.SetReadDeadline(time.Now().Add(udpIdle))
			n, err := src.Read(buf)
			if err != nil {
				if os.IsTimeout(err) && time.Since(time.Unix(0, last.Load())) < udpIdle {
					continue
				}
				return
			}
			last.Store(time.Now().UnixNano())
			if _, err := dst.Write(buf[:n]); err != nil {
				return
			}
		}
	}
	go one(a, b)
	go one(b, a)
	<-done
	a.Close()
	b.Close()
	<-done
}

// pipe is a packet device with a network stack behind it instead of a kernel
// interface. WireGuard writes decrypted packets in and reads replies out.
type pipe struct {
	ep     *channel.Endpoint
	stack  *stack.Stack
	events chan tun.Event
	out    chan *buffer.View
	mtu    int
	once   sync.Once
	closed chan struct{}
}

func newPipe(mtu int, f *flows) (*pipe, error) {
	p := &pipe{
		ep:     channel.New(1024, uint32(mtu), ""),
		events: make(chan tun.Event, 1),
		out:    make(chan *buffer.View, 256),
		mtu:    mtu,
		closed: make(chan struct{}),
	}
	s, err := core.CreateStack(&core.Config{LinkEndpoint: p.ep, TransportHandler: f})
	if err != nil {
		return nil, err
	}
	f.install(s)
	p.stack = s
	p.ep.AddNotify(p)
	p.events <- tun.EventUp
	return p, nil
}

func (p *pipe) WriteNotify() {
	pkt := p.ep.Read()
	if pkt == nil {
		return
	}
	v := pkt.ToView()
	pkt.DecRef()
	select {
	case p.out <- v:
	case <-p.closed:
		v.Release()
	}
}

func (p *pipe) File() *os.File           { return nil }
func (p *pipe) Name() (string, error)    { return "idspoof", nil }
func (p *pipe) MTU() (int, error)        { return p.mtu, nil }
func (p *pipe) Events() <-chan tun.Event { return p.events }
func (p *pipe) BatchSize() int           { return 1 }

func (p *pipe) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case v := <-p.out:
		n, err := v.Read(bufs[0][offset:])
		v.Release()
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		return 1, nil
	case <-p.closed:
		return 0, os.ErrClosed
	}
}

func (p *pipe) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		b = b[offset:]
		if len(b) == 0 {
			continue
		}
		var proto tcpip.NetworkProtocolNumber
		switch b[0] >> 4 {
		case 4:
			proto = header.IPv4ProtocolNumber
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		p.ep.InjectInbound(proto, pkt)
		pkt.DecRef()
	}
	return len(bufs), nil
}

func (p *pipe) Close() error {
	p.once.Do(func() {
		close(p.closed)
		close(p.events)
		p.ep.Close()
		p.stack.Close()
	})
	return nil
}
