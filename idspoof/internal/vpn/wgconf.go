package vpn

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// WGConf is a parsed WireGuard configuration.
type WGConf struct {
	PrivateKey [32]byte
	Addresses  []netip.Prefix
	DNS        []netip.Addr
	MTU        int
	Peers      []WGPeer
	// Ignored lists settings that were present and are deliberately not used,
	// such as PostUp: an imported file must not run commands as root.
	Ignored []string
}

// WGPeer is one [Peer] section.
type WGPeer struct {
	PublicKey    [32]byte
	PresharedKey *[32]byte
	Endpoint     string // host:port as written
	AllowedIPs   []netip.Prefix
	Keepalive    int
	Wrap         *Wrap // set when the server also takes wrapped WireGuard
}

const defaultMTU = 1420

func parseKey(s string) (k [32]byte, err error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return k, fmt.Errorf("is not a WireGuard key (44 characters of base64)")
	}
	copy(k[:], b)
	return k, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parsePrefix(s string) (netip.Prefix, error) {
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	return netip.ParsePrefix(s)
}

// ParseWG reads a wg-quick style configuration.
func ParseWG(body string) (*WGConf, error) {
	c := &WGConf{MTU: defaultMTU}
	section := ""
	havePriv := false
	var peer *WGPeer
	ignored := map[string]bool{}
	for n, raw := range strings.Split(body, "\n") {
		line := raw
		if strings.HasPrefix(strings.TrimSpace(line), wrapComment) && peer != nil {
			w, err := parseWrap(line)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", n+1, err)
			}
			peer.Wrap = w
			continue
		}
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		bad := func(err error) error { return fmt.Errorf("line %d: %s %w", n+1, strings.SplitN(line, "=", 2)[0], err) }
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			switch section {
			case "interface":
			case "peer":
				c.Peers = append(c.Peers, WGPeer{})
				peer = &c.Peers[len(c.Peers)-1]
			default:
				return nil, fmt.Errorf("line %d: unknown section %s", n+1, line)
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", n+1)
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch section + "." + k {
		case "interface.privatekey":
			key, err := parseKey(v)
			if err != nil {
				return nil, bad(err)
			}
			c.PrivateKey, havePriv = key, true
		case "interface.address":
			for _, a := range splitList(v) {
				p, err := parsePrefix(a)
				if err != nil {
					return nil, bad(err)
				}
				c.Addresses = append(c.Addresses, p)
			}
		case "interface.dns":
			for _, a := range splitList(v) {
				// wg-quick also allows search domains here; they are not used.
				if ip, err := netip.ParseAddr(a); err == nil {
					c.DNS = append(c.DNS, ip)
				}
			}
		case "interface.mtu":
			m, err := strconv.Atoi(v)
			if err != nil || m < 576 || m > 9000 {
				return nil, bad(fmt.Errorf("must be 576-9000"))
			}
			c.MTU = m
		case "interface.preup", "interface.postup", "interface.predown", "interface.postdown",
			"interface.table", "interface.saveconfig", "interface.fwmark", "interface.listenport":
			ignored[strings.TrimSpace(strings.SplitN(line, "=", 2)[0])] = true
		case "peer.publickey":
			key, err := parseKey(v)
			if err != nil {
				return nil, bad(err)
			}
			peer.PublicKey = key
		case "peer.presharedkey":
			key, err := parseKey(v)
			if err != nil {
				return nil, bad(err)
			}
			peer.PresharedKey = &key
		case "peer.endpoint":
			if _, p, err := net.SplitHostPort(v); err != nil {
				return nil, bad(err)
			} else if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
				return nil, bad(fmt.Errorf("has a bad port"))
			}
			peer.Endpoint = v
		case "peer.allowedips":
			for _, a := range splitList(v) {
				p, err := parsePrefix(a)
				if err != nil {
					return nil, bad(err)
				}
				peer.AllowedIPs = append(peer.AllowedIPs, p.Masked())
			}
		case "peer.persistentkeepalive":
			if v == "off" {
				v = "0"
			}
			s, err := strconv.Atoi(v)
			if err != nil || s < 0 || s > 65535 {
				return nil, bad(fmt.Errorf("must be 0-65535"))
			}
			peer.Keepalive = s
		case "interface.jc", "interface.jmin", "interface.jmax", "interface.s1", "interface.s2", "interface.h1", "interface.obfuscatekey":
			return nil, fmt.Errorf("line %d: %s belongs to an obfuscated WireGuard variant, which is not supported", n+1, k)
		default:
			return nil, fmt.Errorf("line %d: unknown setting %q", n+1, k)
		}
	}
	if !havePriv {
		return nil, fmt.Errorf("[Interface] has no PrivateKey")
	}
	if len(c.Addresses) == 0 {
		return nil, fmt.Errorf("[Interface] has no Address")
	}
	if len(c.Peers) == 0 {
		return nil, fmt.Errorf("there is no [Peer]")
	}
	for i, p := range c.Peers {
		if p.PublicKey == ([32]byte{}) {
			return nil, fmt.Errorf("peer %d has no PublicKey", i+1)
		}
	}
	for k := range ignored {
		c.Ignored = append(c.Ignored, k)
	}
	sort.Strings(c.Ignored)
	return c, nil
}

// uapi renders the configuration for the WireGuard engine. Endpoint names are
// resolved here, once, so a later DNS change cannot move the server.
func (c *WGConf) uapi(ctx context.Context, out Outbound) (string, []netip.AddrPort, error) {
	var b strings.Builder
	var eps []netip.AddrPort
	fmt.Fprintf(&b, "private_key=%s\nreplace_peers=true\n", hex.EncodeToString(c.PrivateKey[:]))
	if out.Mark != 0 {
		fmt.Fprintf(&b, "fwmark=%d\n", out.Mark)
	}
	for _, p := range c.Peers {
		fmt.Fprintf(&b, "public_key=%s\nreplace_allowed_ips=true\n", hex.EncodeToString(p.PublicKey[:]))
		if p.PresharedKey != nil {
			fmt.Fprintf(&b, "preshared_key=%s\n", hex.EncodeToString(p.PresharedKey[:]))
		}
		if p.Endpoint != "" {
			ep, err := resolveEndpoint(ctx, p.Endpoint, out)
			if err != nil {
				return "", nil, err
			}
			eps = append(eps, ep)
			fmt.Fprintf(&b, "endpoint=%s\n", ep)
			// Keepalives hold the NAT mapping open and let us notice a dead
			// server, so a client always sends them.
			ka := p.Keepalive
			if ka == 0 {
				ka = 25
			}
			fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", ka)
		}
		for _, a := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a)
		}
	}
	return b.String(), eps, nil
}

func resolveEndpoint(ctx context.Context, hp string, out Outbound) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(hp)
	if err != nil {
		return netip.AddrPort{}, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(a, uint16(n)), nil
	}
	addrs, err := out.lookup(ctx, host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("resolving the server name %s: %w", host, err)
	}
	return netip.AddrPortFrom(addrs[0].Unmap(), uint16(n)), nil
}
