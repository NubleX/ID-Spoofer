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
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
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
	logf Logf
	slot chan struct{}
	ctx  context.Context
	stop context.CancelFunc
}

func newFlows(dial DialFunc, logf Logf) *flows {
	ctx, stop := context.WithCancel(context.Background())
	return &flows{dial: dial, logf: logf, slot: make(chan struct{}, maxFlows), ctx: ctx, stop: stop}
}

func target(id stack.TransportEndpointID) string {
	a, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	return netip.AddrPortFrom(a.Unmap(), id.LocalPort).String()
}

func (f *flows) HandleTCP(c adapter.TCPConn) { f.handle(c, "tcp", target(c.ID())) }
func (f *flows) HandleUDP(c adapter.UDPConn) { f.handle(c, "udp", target(c.ID())) }

func (f *flows) handle(c net.Conn, network, to string) {
	select {
	case f.slot <- struct{}{}:
	default:
		c.Close()
		return
	}
	go func() {
		defer func() { <-f.slot }()
		defer c.Close()
		ctx, cancel := context.WithTimeout(f.ctx, dialTimeout)
		far, err := f.dial(ctx, network, to)
		cancel()
		if err != nil {
			return
		}
		defer far.Close()
		stop := context.AfterFunc(f.ctx, func() { c.Close(); far.Close() })
		defer stop()
		if network == "udp" {
			relayUDP(c, far)
			return
		}
		relay(c, far)
	}()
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
		buf := make([]byte, 65535)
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

func newPipe(mtu int, h adapter.TransportHandler) (*pipe, error) {
	p := &pipe{
		ep:     channel.New(1024, uint32(mtu), ""),
		events: make(chan tun.Event, 1),
		out:    make(chan *buffer.View, 256),
		mtu:    mtu,
		closed: make(chan struct{}),
	}
	s, err := core.CreateStack(&core.Config{LinkEndpoint: p.ep, TransportHandler: h})
	if err != nil {
		return nil, err
	}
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
