package vpn

import (
	"bytes"
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/tun/tuntest"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/netident"
)

// The order in which Linux sends the options of a SYN.
var linuxSYN = []byte{2, 4, 0x05, 0x64, 4, 2, 8, 10, 0, 0, 0, 9, 0, 0, 0, 0, 1, 3, 3, 7}

// mk builds a packet with correct checksums.
func mk(src, dst string, proto byte, sport, dport uint16, flags byte, opts, data []byte) []byte {
	s, d := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	sa, da := tcpip.AddrFromSlice(s.AsSlice()), tcpip.AddrFromSlice(d.AsSlice())
	head := 20
	if s.Is6() {
		head = 40
	}
	var l4 []byte
	tp := tcpip.TransportProtocolNumber(proto)
	switch proto {
	case protoTCP:
		l4 = make([]byte, 20+len(opts)+len(data))
		h := header.TCP(l4)
		h.Encode(&header.TCPFields{SrcPort: sport, DstPort: dport, SeqNum: 7, DataOffset: uint8(20 + len(opts)), Flags: header.TCPFlags(flags), WindowSize: 64240})
		copy(l4[20:], opts)
		copy(l4[20+len(opts):], data)
		h.SetChecksum(^checksum.Checksum(l4, header.PseudoHeaderChecksum(tp, sa, da, uint16(len(l4)))))
	case protoUDP:
		l4 = make([]byte, 8+len(data))
		h := header.UDP(l4)
		h.Encode(&header.UDPFields{SrcPort: sport, DstPort: dport, Length: uint16(len(l4))})
		copy(l4[8:], data)
		h.SetChecksum(^checksum.Checksum(l4, header.PseudoHeaderChecksum(tp, sa, da, uint16(len(l4)))))
	case protoICMP:
		l4 = append([]byte{flags, 0, 0, 0, 0, 0, 0, 0}, data...)
		c := ^checksum.Checksum(l4, 0)
		l4[2], l4[3] = byte(c>>8), byte(c)
	}
	b := make([]byte, head, head+len(l4))
	if head == 20 {
		h := header.IPv4(b)
		h.Encode(&header.IPv4Fields{TotalLength: uint16(head + len(l4)), TTL: 64, Protocol: proto, Flags: header.IPv4FlagDontFragment, SrcAddr: sa, DstAddr: da})
		h.SetChecksum(^h.CalculateChecksum())
	} else {
		header.IPv6(b).Encode(&header.IPv6Fields{PayloadLength: uint16(len(l4)), TransportProtocol: tp, HopLimit: 64, SrcAddr: sa, DstAddr: da})
	}
	return append(b, l4...)
}

// valid checks every checksum of a packet.
func valid(t *testing.T, what string, b []byte) {
	t.Helper()
	p, ok := inspect(b)
	if !ok {
		t.Fatalf("%s: not a packet", what)
	}
	if p.src.Is4() && header.IPv4(b).CalculateChecksum() != 0xffff {
		t.Errorf("%s: wrong IP checksum", what)
	}
	l4 := b[p.l4:]
	sum := uint16(0)
	if p.proto != protoICMP {
		sum = header.PseudoHeaderChecksum(tcpip.TransportProtocolNumber(p.proto), tcpip.AddrFromSlice(p.src.AsSlice()), tcpip.AddrFromSlice(p.dst.AsSlice()), uint16(len(l4)))
	}
	if checksum.Checksum(l4, sum) != 0xffff {
		t.Errorf("%s: wrong transport checksum", what)
	}
}

func TestReplaceKeepsChecksums(t *testing.T) {
	for _, v := range []struct{ src, dst, to string }{{"198.18.0.1", "203.0.113.9", "10.86.0.2"}, {"fd1d:5f00::1", "2001:db8::9", "fd00::2"}} {
		for _, proto := range []byte{protoTCP, protoUDP} {
			for _, data := range []string{"", "x", "even"} {
				b := mk(v.src, v.dst, proto, 40000, 443, 2, nil, []byte(data))
				valid(t, "fresh", b)
				p, _ := inspect(b)
				p.replace(true, netip.MustParseAddr(v.to))
				valid(t, "source", b)
				p.replace(false, netip.MustParseAddr(v.src))
				valid(t, "destination", b)
				if q, _ := inspect(b); q.src.String() != v.to || q.dst.String() != v.src || q.sport != 40000 {
					t.Errorf("addresses: %+v", q)
				}
			}
		}
	}
}

func TestPersonaInTheTunnel(t *testing.T) {
	want := map[netident.PersonaType][]byte{
		netident.PersonaWindows: {2, 4, 0x05, 0x64, 1, 3, 3, 7, 1, 1, 4, 2},
		netident.PersonaMacOS:   {2, 4, 0x05, 0x64, 1, 3, 3, 7, 1, 1, 8, 10, 0, 0, 0, 9, 0, 0, 0, 0, 4, 2, 0, 0},
		netident.PersonaLinux:   linuxSYN,
	}
	for persona, opts := range want {
		r, err := netident.NewRewriter(persona)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range [][2]string{{"10.86.0.2", "203.0.113.9"}, {"fd00::2", "2001:db8::9"}} {
			out := r.Outgoing(mk(v[0], v[1], protoTCP, 1, 443, 2, linuxSYN, []byte("fast open")))
			valid(t, string(persona), out)
			p, _ := inspect(out)
			h := header.TCP(out[p.l4:])
			if !bytes.Equal(h.Options(), opts) || string(h.Payload()) != "fast open" {
				t.Errorf("%s: options % x, payload %q", persona, h.Options(), h.Payload())
			}
			if p.src.Is4() && persona == netident.PersonaWindows && (header.IPv4(out).TTL() != 128 || header.IPv4(out).ID() == 0) {
				t.Errorf("windows: TTL %d, ID %d", header.IPv4(out).TTL(), header.IPv4(out).ID())
			}
		}
		// Without timestamps in the original none may appear.
		out := r.Outgoing(mk("10.86.0.2", "203.0.113.9", protoTCP, 1, 443, 2, []byte{2, 4, 5, 0x64, 1, 1, 4, 2}, nil))
		if p, _ := inspect(out); bytes.Contains(header.TCP(out[p.l4:]).Options(), []byte{8, 10}) {
			t.Errorf("%s: timestamps were invented", persona)
		}
	}
	r, _ := netident.NewRewriter(netident.PersonaWindows)
	if b := mk("10.86.0.2", "203.0.113.9", protoUDP, 1, 33434, 0, nil, nil); true {
		header.IPv4(b).SetTTL(3) // traceroute
		if header.IPv4(r.Outgoing(b)).TTL() != 3 {
			t.Error("traceroute would not work")
		}
	}
	// Nothing a program can send may crash the tunnel.
	good := mk("10.86.0.2", "203.0.113.9", protoTCP, 1, 443, 2, linuxSYN, nil)
	for i := range good {
		for _, x := range []byte{0, 0xff, good[i] ^ 0x80} {
			b := append([]byte(nil), good...)
			b[i] = x
			r.Outgoing(b)
			r.Outgoing(append([]byte(nil), good[:i]...))
		}
	}
	if _, err := netident.NewRewriter("beos"); err == nil {
		t.Error("unknown persona accepted")
	}
}

func TestSharedSortsReplies(t *testing.T) {
	const wg, far = "10.86.0.2", "203.0.113.9"
	own := tuntest.NewChannelTUN()
	s := newShared(own.TUN(), []netip.Prefix{netip.MustParsePrefix(wg + "/32")}, 1420, nil)
	defer s.Close()
	in := func(b []byte) string {
		o, sys := s.receive(b)
		if sys {
			valid(t, "to the system", b)
			if p, _ := inspect(b); p.dst != tunAddr4 {
				t.Errorf("sent to %s", p.dst)
			}
		}
		return map[[2]bool]string{{true, false}: "own", {false, true}: "system", {false, false}: "drop"}[[2]bool{o, sys}]
	}
	check := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
	}

	// A connection of this process.
	mine := mk(wg, far, protoTCP, 1000, 443, 2, nil, nil)
	p, _ := inspect(mine)
	s.remember(&p, true)
	check("own reply", in(mk(far, wg, protoTCP, 443, 1000, 0x12, nil, nil)), "own")
	// The same ports, used by the system.
	check("system reply", in(mk(far, wg, protoTCP, 443, 1001, 0x12, nil, nil)), "system")
	check("somebody connects", in(mk(far, wg, protoTCP, 5555, 22, 0x02, nil, nil)), "drop")
	check("stray datagram", in(mk(far, wg, protoUDP, 53, 5353, 0, nil, nil)), "drop")
	check("ping from outside", in(mk(far, wg, protoICMP, 0, 0, 8, nil, nil)), "drop")
	check("pong", in(mk(far, wg, protoICMP, 0, 0, 0, nil, nil)), "system")
	check("for somebody else", in(mk(far, "10.86.0.3", protoTCP, 443, 1001, 0x12, nil, nil)), "drop")

	out := mk("198.18.0.1", far, protoUDP, 2000, 443, 0, nil, []byte("quic"))
	p, _ = inspect(out)
	if !s.carries(&p) {
		t.Fatal("the system's datagram was not taken")
	}
	s.send(&p)
	sent := <-s.out
	valid(t, "from the system", sent)
	if q, _ := inspect(sent); q.src.String() != wg {
		t.Errorf("source %s", q.src)
	}
	check("datagram reply", in(mk(far, wg, protoUDP, 443, 2000, 0, nil, []byte("ok"))), "system")

	// An error about the system's datagram must quote the address it used.
	e := mk(far, wg, protoICMP, 0, 0, 3, nil, sent[:28])
	check("error", in(e), "system")
	if q, _ := inspect(e[28:]); q.src != tunAddr4 || header.IPv4(e[28:]).CalculateChecksum() != 0xffff {
		t.Errorf("quoted source %s", q.src)
	}

	for what, b := range map[string][]byte{
		"dns":       mk("198.18.0.1", far, protoUDP, 1, 53, 0, nil, nil),
		"container": mk("172.17.0.2", far, protoTCP, 1, 443, 2, nil, nil),
		"onion":     mk("198.18.0.1", "198.19.0.1", protoTCP, 1, 443, 2, nil, nil),
		"ipv6":      mk("fd1d:5f00::1", "2001:db8::9", protoTCP, 1, 443, 2, nil, nil),
	} {
		if p, _ := inspect(b); s.carries(&p) {
			t.Errorf("%s went out as it is", what)
		}
	}
}
