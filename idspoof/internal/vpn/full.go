package vpn

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// Full mode: a TUN device receives everything this machine sends to the
// internet, and the flows behind it carry it on through the current link.
// While no link is up the device stays, so traffic waits or fails but never
// leaves by the direct way.

// tunMTU fits inside WireGuard on an ordinary network.
const tunMTU = 1420

// tunHead is the room the engine needs in front of each packet.
const tunHead = 32

// setup is what the operating system must be told.
type setup struct {
	up, down []command
	// last runs once names resolve through the tunnel.
	last []command
}

type fullMode struct {
	dev   tun.Device
	pipe  *pipe
	flows *flows
	guard *guard
	logf  Logf
	// packets returns the current link's packet path, or nil.
	packets func() *shared
	wg      sync.WaitGroup
	last    []command
}

func startFull(f *flows, mtu int, packets func() *shared, logf Logf) (*fullMode, error) {
	dev, err := tun.CreateTUN(tunName, mtu)
	if err != nil {
		return nil, fmt.Errorf("creating the network device: %w", tunHint(err))
	}
	name, err := dev.Name()
	if err != nil {
		dev.Close()
		return nil, err
	}
	p, err := newPipe(mtu, f)
	if err != nil {
		dev.Close()
		return nil, err
	}
	m := &fullMode{dev: dev, pipe: p, flows: f, logf: logf, packets: packets}
	m.wg.Add(3)
	go func() {
		defer m.wg.Done()
		for range dev.Events() {
		}
	}()
	go m.inbound()
	go m.outbound()

	s, err := systemSetup(name, mtu)
	if err != nil {
		m.Close()
		return nil, err
	}
	runAll(s.down) // whatever a session that was killed together with its guard left
	if m.guard, err = startGuard(s.down); err != nil {
		m.Close()
		return nil, err
	}
	for _, c := range s.up {
		if err := c.run(); err != nil && !c.MayFail {
			m.Close()
			return nil, err
		}
	}
	m.last = s.last
	return m, nil
}

// settle waits until the system itself gets an answer through the device. The
// first packets can be lost while an address is still being set up, and some
// systems remember a name that failed. An answer that never comes means that
// something here blocks the tunnel, and the changes are undone.
func (m *fullMode) settle(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	r := newResolver(dnsSpec{servers: []string{netip.AddrPortFrom(tunDNS, 53).String()}, local: true}, nil, nil, nil)
	for {
		try, done := context.WithTimeout(ctx, 3*time.Second)
		err := r.check(try)
		done()
		if err == nil {
			runAll(m.last)
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("this system does not use the tunnel: no DNS answer came back through it; a firewall may block it")
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// Close gives the system its own routes and DNS back, then removes the device.
func (m *fullMode) Close() {
	if m.guard != nil {
		if err := m.guard.release(); err != nil {
			m.logf("cleaning up: %v", err)
		}
	}
	m.flows.stop()
	m.dev.Close()
	m.pipe.Close()
	m.wg.Wait()
}

// outbound moves packets from this machine into the flows.
func (m *fullMode) outbound() {
	defer m.wg.Done()
	n := m.dev.BatchSize()
	bufs, sizes := make([][]byte, n), make([]int, n)
	for i := range bufs {
		bufs[i] = make([]byte, tunHead+65535)
	}
	pkts := make([][]byte, 0, n)
	for {
		got, err := m.dev.Read(bufs, sizes, tunHead)
		if got == 0 && err != nil {
			if !isClosed(err) {
				m.logf("the network device stopped: %v", err)
			}
			return
		}
		pkts = pkts[:0]
		share := m.packets()
		for i := range got {
			if sizes[i] == 0 {
				continue
			}
			if share != nil {
				if p, ok := inspect(bufs[i][tunHead : tunHead+sizes[i]]); ok && share.carries(&p) {
					share.system.CompareAndSwap(nil, &tunWriter{m.dev})
					share.send(&p)
					continue
				}
			}
			pkts = append(pkts, bufs[i][:tunHead+sizes[i]])
		}
		m.pipe.Write(pkts, tunHead)
	}
}

// inbound moves replies back.
func (m *fullMode) inbound() {
	defer m.wg.Done()
	buf := [][]byte{make([]byte, tunHead+65535)}
	sizes := []int{0}
	for {
		if _, err := m.pipe.Read(buf, sizes, tunHead); err != nil {
			return
		}
		if sizes[0] == 0 {
			continue
		}
		if _, err := m.dev.Write([][]byte{buf[0][:tunHead+sizes[0]]}, tunHead); isClosed(err) {
			return
		}
	}
}

func isClosed(err error) bool { return errors.Is(err, os.ErrClosed) }

// goesOut reports whether full mode carries traffic to an address.
// Broadcasts and multicast belong to the local network.
func goesOut(a netip.Addr) bool {
	return a.IsValid() && !a.IsMulticast() && !a.IsLoopback() && !a.IsUnspecified() && !a.IsLinkLocalUnicast() && a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}
