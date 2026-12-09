// pktrewrite.go rewrites outgoing packets so that they look like those of
// another operating system. Linux feeds it from NFQUEUE; a WireGuard tunnel
// feeds it directly on every system. It rewrites:
//
//   1. IP ID field: Linux sets it to 0 when DF is set. Windows uses an
//      incrementing non-zero counter. p0f checks this (quirk "id+").
//
//   2. TCP options ordering: Linux sends MSS,SACK,TS,NOP,WScale.
//      Windows sends MSS,NOP,WScale,NOP,NOP,SACKPermitted.
//      With timestamps disabled, the correct Windows order is:
//        02 04 05 b4   MSS=1460
//        01            NOP
//        03 03 08      WScale=8
//        01            NOP
//        01            NOP
//        04 02         SACK Permitted
//
// Pure Go on raw bytes, no CGo.

package netident

import (
	"encoding/binary"
	"fmt"
	"os"
	"sync/atomic"
)

// ipIDCounter is our incrementing IP ID to mimic Windows/macOS behaviour.
var ipIDCounter atomic.Uint32

// activePersona is the persona type currently being applied. Set by Apply(),
// read by the NFQUEUE rewriter goroutine.
var activePersona atomic.Value // stores PersonaType

func init() {
	// Seed with a non-zero value.
	ipIDCounter.Store(0x1000)
	activePersona.Store(PersonaWindows)
}

// nextIPID returns the next incrementing IP ID value (16-bit wrapping).
func nextIPID() uint16 {
	return uint16(ipIDCounter.Add(1))
}

// windowsTCPOptions builds the exact TCP options bytes Windows 10/11 sends
// on a SYN packet (no timestamps).
// Layout: MSS, NOP, WScale, NOP, NOP, SACKPermitted
func windowsTCPOptions(mss uint16, wscale uint8) []byte {
	return []byte{
		// MSS (Kind=2, Length=4, Value=mss)
		0x02, 0x04, byte(mss >> 8), byte(mss),
		// NOP (Kind=1)
		0x01,
		// Window Scale (Kind=3, Length=3, Value=wscale)
		0x03, 0x03, wscale,
		// NOP, NOP
		0x01, 0x01,
		// SACK Permitted (Kind=4, Length=2)
		0x04, 0x02,
	}
}

// macosTCPOptions builds the exact TCP options bytes macOS Sonoma+ sends
// on a SYN packet (with timestamps).
// Layout: MSS, NOP, WScale, NOP, NOP, Timestamps, SACKPermitted, EOL+pad
func macosTCPOptions(mss uint16, wscale uint8, tsVal, tsEcr uint32) []byte {
	opts := []byte{
		// MSS (Kind=2, Length=4, Value=mss)
		0x02, 0x04, byte(mss >> 8), byte(mss),
		// NOP (Kind=1)
		0x01,
		// Window Scale (Kind=3, Length=3, Value=wscale)
		0x03, 0x03, wscale,
		// NOP, NOP
		0x01, 0x01,
		// Timestamps (Kind=8, Length=10, TSval, TSecr)
		0x08, 0x0A,
		byte(tsVal >> 24), byte(tsVal >> 16), byte(tsVal >> 8), byte(tsVal),
		byte(tsEcr >> 24), byte(tsEcr >> 16), byte(tsEcr >> 8), byte(tsEcr),
		// SACK Permitted (Kind=4, Length=2)
		0x04, 0x02,
		// EOL (Kind=0) + pad to 4-byte boundary
		0x00,
	}
	return opts
}

// extractTimestamp parses TCP options to find the Timestamps option (Kind=8)
// and returns (TSval, TSecr, found).
func extractTimestamp(opts []byte) (tsVal, tsEcr uint32, found bool) {
	i := 0
	for i < len(opts) {
		kind := opts[i]
		switch kind {
		case 0: // EOL
			return 0, 0, false
		case 1: // NOP
			i++
		default:
			if i+1 >= len(opts) {
				return 0, 0, false
			}
			length := int(opts[i+1])
			if length < 2 || i+length > len(opts) {
				return 0, 0, false
			}
			if kind == 8 && length == 10 { // Timestamps
				tsVal = binary.BigEndian.Uint32(opts[i+2 : i+6])
				tsEcr = binary.BigEndian.Uint32(opts[i+6 : i+10])
				return tsVal, tsEcr, true
			}
			i += length
		}
	}
	return 0, 0, false
}

// extractKernelTCPParams parses TCP options to find the kernel's actual MSS
// (Kind=2) and Window Scale (Kind=3). These MUST be preserved when rewriting,
// otherwise the kernel and the remote peer will compute window values
// differently and the TCP connection will stall after handshake even though
// it appears to establish. We can lie about option ORDER (which is what
// passive fingerprinters key on) but we cannot lie about these values.
func extractKernelTCPParams(opts []byte) (mss uint16, wscale uint8, mssFound, wsFound bool) {
	i := 0
	for i < len(opts) {
		kind := opts[i]
		switch kind {
		case 0: // EOL
			return
		case 1: // NOP
			i++
		default:
			if i+1 >= len(opts) {
				return
			}
			length := int(opts[i+1])
			if length < 2 || i+length > len(opts) {
				return
			}
			switch {
			case kind == 2 && length == 4:
				mss = binary.BigEndian.Uint16(opts[i+2 : i+4])
				mssFound = true
			case kind == 3 && length == 3:
				wscale = opts[i+2]
				wsFound = true
			}
			i += length
		}
	}
	return
}

// personaWScale returns the TCP window scale factor for each persona.
func personaWScale(p PersonaType) uint8 {
	switch p {
	case PersonaiOS:
		return 16
	case PersonaLinux:
		return 7
	case PersonaAndroid:
		return 8 // Android WiFi typical — explicit for clarity
	default: // Windows, macOS
		return 8
	}
}

// linuxTCPOptions builds TCP options in Linux kernel SYN order:
// MSS, SACK Permitted, Timestamps, NOP, WScale
// This is the order the Linux kernel emits by default — different from both
// Windows (MSS,NOP,WS,NOP,NOP,SOK) and macOS (MSS,NOP,WS,NOP,NOP,TS,SOK).
func linuxTCPOptions(mss uint16, wscale uint8, tsVal, tsEcr uint32) []byte {
	return []byte{
		// MSS (Kind=2, Length=4)
		0x02, 0x04, byte(mss >> 8), byte(mss),
		// SACK Permitted (Kind=4, Length=2)
		0x04, 0x02,
		// Timestamps (Kind=8, Length=10, TSval, TSecr)
		0x08, 0x0A,
		byte(tsVal >> 24), byte(tsVal >> 16), byte(tsVal >> 8), byte(tsVal),
		byte(tsEcr >> 24), byte(tsEcr >> 16), byte(tsEcr >> 8), byte(tsEcr),
		// NOP (Kind=1)
		0x01,
		// Window Scale (Kind=3, Length=3)
		0x03, 0x03, wscale,
	}
}

// buildTCPOptions dispatches to the correct options builder based on the
// active persona type. origOpts is the original TCP options from the packet
// (needed to extract timestamp values for macOS/iOS/Linux).
func buildTCPOptions(persona PersonaType, mss uint16, wscale uint8, origOpts []byte) []byte {
	switch persona {
	case PersonaMacOS, PersonaiOS:
		tsVal, tsEcr, found := extractTimestamp(origOpts)
		if !found {
			tsVal = 1
			tsEcr = 0
		}
		return macosTCPOptions(mss, wscale, tsVal, tsEcr)
	case PersonaLinux, PersonaAndroid:
		// Android uses the Linux kernel — same TCP options order.
		// Parameters differ (see AndroidPersona) but byte layout is identical.
		tsVal, tsEcr, found := extractTimestamp(origOpts)
		if !found {
			tsVal = 1
			tsEcr = 0
		}
		return linuxTCPOptions(mss, wscale, tsVal, tsEcr)
	default: // PersonaWindows
		return windowsTCPOptions(mss, wscale)
	}
}

// rewriteSYNPacket rewrites a packet for the active persona, for NFQUEUE. The
// persona's sysctls make the kernel offer every option the persona needs.
func rewriteSYNPacket(pkt []byte) ([]byte, error) {
	persona, _ := activePersona.Load().(PersonaType)
	if len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != 6 {
		return pkt, nil // only IPv4 TCP arrives here
	}
	return rewrite(pkt, persona, nextIPID(), 0, true), nil
}

// Rewriter applies a persona to every packet of a tunnel.
type Rewriter struct {
	persona PersonaType
	ttl     byte
	id      atomic.Uint32
}

// NewRewriter returns the rewriter for a persona.
func NewRewriter(p PersonaType) (*Rewriter, error) {
	r := &Rewriter{persona: p}
	switch p {
	case PersonaWindows:
		r.ttl = 128
	case PersonaMacOS, PersonaiOS, PersonaLinux, PersonaAndroid:
		r.ttl = 64
	default:
		return nil, fmt.Errorf("unknown persona %q: use windows, macos, linux, ios or android", p)
	}
	r.id.Store(uint32(os.Getpid()) | 0x1000)
	return r, nil
}

// Outgoing returns the packet as the persona would have sent it. It may change
// pkt in place. Options the system did not offer are never added: the other
// side would use them, and this system would not understand.
func (r *Rewriter) Outgoing(pkt []byte) []byte {
	id := uint16(0)
	if r.persona == PersonaWindows || r.persona == PersonaMacOS || r.persona == PersonaiOS {
		if id = uint16(r.id.Add(1)); id == 0 {
			id = uint16(r.id.Add(1))
		}
	}
	return rewrite(pkt, r.persona, id, r.ttl, false)
}

// rewrite changes the IP ID, the hop limit and the order of the TCP options.
// id and ttl of zero leave the original. add fills in options the persona has
// and the packet lacks.
func rewrite(pkt []byte, persona PersonaType, id uint16, ttl byte, add bool) []byte {
	if len(pkt) < 20 {
		return pkt
	}
	var head int
	var tcp bool
	switch pkt[0] >> 4 {
	case 4:
		head = int(pkt[0]&0xF) * 4
		if head < 20 || len(pkt) < head {
			return pkt
		}
		frag := binary.BigEndian.Uint16(pkt[6:8])
		// Pieces of one datagram share their ID, so only whole ones get a new one.
		if id != 0 && frag&0x3fff == 0 {
			binary.BigEndian.PutUint16(pkt[4:6], id)
		}
		if ttl != 0 && standardTTL(pkt[8]) {
			pkt[8] = ttl
		}
		tcp = pkt[9] == 6 && frag&0x3fff == 0
		recalcIPChecksum(pkt, head)
	case 6:
		head = 40
		if len(pkt) < head {
			return pkt
		}
		if ttl != 0 && standardTTL(pkt[7]) {
			pkt[7] = ttl
		}
		tcp = pkt[6] == 6
	default:
		return pkt
	}
	const syn = 0x02
	if !tcp || len(pkt) < head+20 || pkt[head+13]&syn == 0 {
		return pkt
	}
	off := int(pkt[head+12]>>4) * 4
	if off < 20 || len(pkt) < head+off {
		return pkt
	}
	orig := pkt[head+20 : head+off]
	var opts []byte
	if add {
		mss, ws, hasMSS, hasWS := extractKernelTCPParams(orig)
		if !hasMSS {
			mss = 1460
		}
		if !hasWS {
			ws = personaWScale(persona)
		}
		opts = buildTCPOptions(persona, mss, ws, orig)
	} else {
		opts = reorderOptions(persona, orig)
	}
	for len(opts)%4 != 0 {
		opts = append(opts, 0) // end of options
	}
	out := make([]byte, 0, head+20+len(opts)+len(pkt)-head-off)
	out = append(out, pkt[:head+20]...)
	out = append(out, opts...)
	out = append(out, pkt[head+off:]...)
	out[head+12] = byte((20+len(opts))/4)<<4 | out[head+12]&0x0F
	if out[0]>>4 == 4 {
		binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
		recalcIPChecksum(out, head)
	} else {
		binary.BigEndian.PutUint16(out[4:6], uint16(len(out)-head))
	}
	recalcTCPChecksum(out, head)
	return out
}

// standardTTL tells a system's own default from a value a program chose, such
// as the small ones of traceroute.
func standardTTL(t byte) bool { return t == 64 || t == 128 || t == 255 }

// reorderOptions puts the options of a SYN into the persona's order, using
// only what is there. Windows sends no timestamps, so there they are dropped.
func reorderOptions(persona PersonaType, orig []byte) []byte {
	have := map[byte][]byte{}
	for i := 0; i < len(orig) && orig[i] != 0; {
		if orig[i] == 1 {
			i++
			continue
		}
		if i+1 >= len(orig) || orig[i+1] < 2 || i+int(orig[i+1]) > len(orig) {
			return append([]byte(nil), orig...) // damaged: leave it alone
		}
		n := int(orig[i+1])
		have[orig[i]] = orig[i : i+n]
		i += n
	}
	const nop, mss, ws, sack, ts = 1, 2, 3, 4, 8
	var order []byte
	switch persona {
	case PersonaMacOS, PersonaiOS:
		order = []byte{mss, nop, ws, nop, nop, ts, sack}
		if have[ts] == nil {
			order = []byte{mss, nop, ws, sack}
		}
	case PersonaLinux, PersonaAndroid:
		order = []byte{mss, sack, ts, nop, ws}
		if have[ts] == nil {
			order = []byte{mss, nop, nop, sack, nop, ws}
		}
	default:
		order = []byte{mss, nop, ws, nop, nop, sack}
	}
	var out []byte
	for i, k := range order {
		if k != nop {
			out = append(out, have[k]...)
			continue
		}
		// Padding belongs to the option after it.
		next := i
		for next < len(order) && order[next] == nop {
			next++
		}
		if next < len(order) && have[order[next]] != nil {
			out = append(out, nop)
		}
	}
	return out
}

// recalcIPChecksum zeroes the IP checksum field and recalculates it.
func recalcIPChecksum(pkt []byte, ihl int) {
	pkt[10] = 0
	pkt[11] = 0
	var sum uint32
	for i := 0; i < ihl; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[10:12], ^uint16(sum))
}

// recalcTCPChecksum recalculates the TCP checksum of an IPv4 or IPv6 packet.
func recalcTCPChecksum(pkt []byte, head int) {
	tcp := pkt[head:]
	tcp[16], tcp[17] = 0, 0
	addrs := pkt[12:20]
	if pkt[0]>>4 == 6 {
		addrs = pkt[8:40]
	}
	sum := uint32(6) + uint32(len(tcp)) // pseudo-header: protocol and length
	for _, b := range [][]byte{addrs, tcp} {
		for ; len(b) > 1; b = b[2:] {
			sum += uint32(binary.BigEndian.Uint16(b))
		}
		if len(b) == 1 {
			sum += uint32(b[0]) << 8
		}
	}
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(tcp[16:18], ^uint16(sum))
}
