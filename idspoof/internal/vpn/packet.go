package vpn

import (
	"encoding/binary"
	"net/netip"
)

// packet is the part of an IP packet that routing needs.
type packet struct {
	b            []byte
	src, dst     netip.Addr
	proto        byte
	l4           int // offset of the transport header; 0 in later fragments
	sport, dport uint16
}

const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

func inspect(b []byte) (packet, bool) {
	p := packet{b: b}
	if len(b) < 20 {
		return p, false
	}
	first := true
	switch b[0] >> 4 {
	case 4:
		p.l4 = int(b[0]&15) * 4
		if p.l4 < 20 || len(b) < p.l4 {
			return p, false
		}
		p.proto = b[9]
		p.src, p.dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		first = binary.BigEndian.Uint16(b[6:8])&0x1fff == 0
	case 6:
		if len(b) < 40 {
			return p, false
		}
		p.l4, p.proto = 40, b[6]
		p.src, p.dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		if p.proto == 44 && len(b) >= 48 { // fragment header
			p.proto, p.l4 = b[40], 48
			first = binary.BigEndian.Uint16(b[42:44])&0xfff8 == 0
		}
	default:
		return p, false
	}
	if !first {
		p.l4 = 0
		return p, true
	}
	if p.proto == protoTCP || p.proto == protoUDP {
		if len(b) < p.l4+8 {
			return p, false
		}
		p.sport, p.dport = binary.BigEndian.Uint16(b[p.l4:]), binary.BigEndian.Uint16(b[p.l4+2:])
	}
	return p, true
}

// adjust updates a checksum after old was replaced by new (RFC 1624).
func adjust(sum []byte, old, new []byte) {
	s := uint32(^binary.BigEndian.Uint16(sum))
	for i := 0; i+1 < len(old); i += 2 {
		s += uint32(^binary.BigEndian.Uint16(old[i:])) + uint32(binary.BigEndian.Uint16(new[i:]))
	}
	for s > 0xffff {
		s = s&0xffff + s>>16
	}
	binary.BigEndian.PutUint16(sum, ^uint16(s))
}

// replace puts another source or destination address into the packet and
// keeps its checksums right. Both addresses are of the packet's family.
func (p *packet) replace(source bool, a netip.Addr) {
	at, n := 12, 4
	if p.dst.Is6() {
		at, n = 8, 16
	}
	if !source {
		at += n
	}
	field := p.b[at : at+n]
	old := append([]byte(nil), field...)
	copy(field, a.AsSlice())
	if n == 4 {
		adjust(p.b[10:12], old, field)
	}
	if source {
		p.src = a
	} else {
		p.dst = a
	}
	if p.l4 == 0 {
		return
	}
	off := -1
	switch p.proto {
	case protoTCP:
		off = 16
	case protoUDP:
		off = 6
	case protoICMPv6:
		off = 2
	}
	if off < 0 || len(p.b) < p.l4+off+2 {
		return
	}
	sum := p.b[p.l4+off : p.l4+off+2]
	if p.proto == protoUDP && n == 4 && sum[0] == 0 && sum[1] == 0 {
		return // sent without a checksum
	}
	adjust(sum, old, field)
}

// icmpError reports whether the packet is an error about another packet, and
// returns the copy of that packet inside it.
func (p *packet) icmpError() ([]byte, bool) {
	if p.l4 == 0 || len(p.b) < p.l4+8 {
		return nil, false
	}
	t := p.b[p.l4]
	if p.proto == protoICMP && (t == 3 || t == 11 || t == 12) || p.proto == protoICMPv6 && t >= 1 && t <= 4 {
		return p.b[p.l4+8:], true
	}
	return nil, false
}

// fixQuoted replaces the source address of the packet inside an ICMP error,
// so that this system recognises its own.
func (p *packet) fixQuoted(inner []byte, from, to netip.Addr) {
	at, n := 12, 4
	if from.Is6() {
		at, n = 8, 16
	}
	if len(inner) < at+n {
		return
	}
	if a, _ := netip.AddrFromSlice(inner[at : at+n]); a != from {
		return
	}
	sum := p.b[p.l4+2 : p.l4+4]
	field := inner[at : at+n]
	old := append([]byte(nil), field...)
	copy(field, to.AsSlice())
	adjust(sum, old, field)
	if n == 4 {
		head := inner[10:12]
		oldHead := append([]byte(nil), head...)
		adjust(head, old, field)
		adjust(sum, oldHead, head)
	}
}
