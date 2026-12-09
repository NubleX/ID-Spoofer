package vpn

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/transport/shadowsocks/core"
	"github.com/xjasonlyu/tun2socks/v2/transport/socks5"
)

// proxyLink reaches the internet through a proxy server.
type proxyLink struct {
	url    *url.URL
	out    Outbound
	cipher core.Cipher // Shadowsocks only
	udp    bool

	checked atomic.Int64 // when the server last answered, in nanoseconds
	misses  atomic.Int32
}

// OpenProxy connects through a socks5://, http:// or ss:// server. The server
// is tried once, so a wrong address fails now and not on the first page load.
func OpenProxy(ctx context.Context, raw string, out Outbound) (Link, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.Port() == "" {
		// url.Parse errors repeat the input, which may hold a password.
		return nil, fmt.Errorf("the proxy must look like socks5://host:port")
	}
	l := &proxyLink{url: u, out: out}
	switch u.Scheme {
	case "socks5":
		l.udp = true
	case "http":
	case "ss":
		method, pass, err := ssUser(u)
		if err != nil {
			return nil, err
		}
		if l.cipher, err = core.PickCipher(method, nil, pass); err != nil {
			return nil, fmt.Errorf("Shadowsocks cipher %s is not supported here", method)
		}
		l.udp = true
	default:
		return nil, fmt.Errorf("proxy type %q is not supported: use socks5, http or ss", u.Scheme)
	}
	if out.through != nil {
		l.udp = false // its UDP needs a socket of this machine
	}
	c, err := l.connect(ctx)
	if err != nil {
		return nil, fmt.Errorf("the proxy %s does not answer: %w", u.Host, err)
	}
	c.Close()
	l.checked.Store(time.Now().UnixNano())
	return l, nil
}

// ssUser reads method:password, either plain or as base64 (SIP002).
func ssUser(u *url.URL) (method, pass string, err error) {
	if u.User == nil {
		return "", "", errors.New("the ss:// address has no cipher and password")
	}
	if p, ok := u.User.Password(); ok {
		return u.User.Username(), p, nil
	}
	s := strings.TrimRight(u.User.Username(), "=")
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.RawStdEncoding} {
		if b, e := enc.DecodeString(s); e == nil {
			if m, p, ok := strings.Cut(string(b), ":"); ok {
				return m, p, nil
			}
		}
	}
	return "", "", errors.New("the ss:// address has no readable cipher and password")
}

// ssURL turns an sslocal JSON config into an ss:// address.
func ssURL(body string) (string, error) {
	var c struct {
		Server   string `json:"server"`
		Port     int    `json:"server_port"`
		Password string `json:"password"`
		Method   string `json:"method"`
	}
	if err := json.Unmarshal([]byte(body), &c); err != nil {
		return "", fmt.Errorf("the Shadowsocks config is not valid JSON")
	}
	if c.Server == "" || c.Port == 0 || c.Method == "" {
		return "", fmt.Errorf("the Shadowsocks config needs server, server_port, method and password")
	}
	u := url.URL{Scheme: "ss", User: url.UserPassword(c.Method, c.Password), Host: net.JoinHostPort(c.Server, strconv.Itoa(c.Port))}
	return u.String(), nil
}

func (l *proxyLink) connect(ctx context.Context) (net.Conn, error) {
	return l.out.Dial(ctx, "tcp", l.url.Host)
}

func (l *proxyLink) UDP() bool { return l.udp }

// Healthy asks the server twice a minute whether it still answers, and gives
// up after two misses in a row.
func (l *proxyLink) Healthy() error {
	if time.Since(time.Unix(0, l.checked.Load())) < 30*time.Second {
		return nil
	}
	l.checked.Store(time.Now().UnixNano())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := l.connect(ctx)
	if err == nil {
		l.misses.Store(0)
		return c.Close()
	}
	if l.misses.Add(1) < 2 {
		l.checked.Store(0) // ask again on the next round
		return nil
	}
	return fmt.Errorf("the proxy %s no longer answers", l.url.Host)
}

func (l *proxyLink) Close() error { return nil }

func socksAddr(address string) (socks5.Addr, error) {
	host, ps, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(ps, 10, 16)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return socks5.SerializeAddr("", ip.Unmap(), uint16(port)), nil
	}
	if len(host) > 255 {
		return nil, fmt.Errorf("host name too long")
	}
	return socks5.SerializeAddr(host, netip.Addr{}, uint16(port)), nil
}

func (l *proxyLink) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	to, err := socksAddr(address)
	if err != nil {
		return nil, err
	}
	if network == "udp" {
		return l.dialUDP(ctx, to)
	}
	c, err := l.connect(ctx)
	if err != nil {
		return nil, err
	}
	// The handshakes below know no context; closing the socket ends them.
	stop := context.AfterFunc(ctx, func() { c.Close() })
	out, err := l.handshake(c, to, address)
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return out, nil
}

func (l *proxyLink) socksUser() *socks5.User {
	if l.url.User == nil {
		return nil
	}
	p, _ := l.url.User.Password()
	return &socks5.User{Username: l.url.User.Username(), Password: p}
}

func (l *proxyLink) handshake(c net.Conn, to socks5.Addr, address string) (net.Conn, error) {
	switch l.url.Scheme {
	case "ss":
		c = l.cipher.StreamConn(c)
		_, err := c.Write(to)
		return c, err
	case "http":
		req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: address}, Host: address, Header: http.Header{}}
		if l.url.User != nil {
			p, _ := l.url.User.Password()
			req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(l.url.User.Username()+":"+p)))
		}
		if err := req.Write(c); err != nil {
			return nil, err
		}
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("the proxy refused: %s", resp.Status)
		}
		if br.Buffered() > 0 {
			return &bufConn{c, br}, nil
		}
		return c, nil
	default:
		_, err := socks5.ClientHandshake(c, to, socks5.CmdConnect, l.socksUser())
		return c, err
	}
}

// bufConn first returns bytes the proxy sent together with its reply.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func (l *proxyLink) dialUDP(ctx context.Context, to socks5.Addr) (net.Conn, error) {
	if !l.udp {
		return nil, ErrNoUDP
	}
	lc := net.ListenConfig{Control: l.out.Control}
	if l.url.Scheme == "ss" {
		srv, err := l.out.lookup(ctx, l.url.Hostname())
		if err != nil {
			return nil, err
		}
		port, _ := strconv.ParseUint(l.url.Port(), 10, 16)
		pc, err := lc.ListenPacket(ctx, "udp", ":0")
		if err != nil {
			return nil, err
		}
		return &udpConn{PacketConn: l.cipher.PacketConn(pc), srv: net.UDPAddrFromAddrPort(netip.AddrPortFrom(srv[0].Unmap(), uint16(port))), to: to}, nil
	}
	c, err := l.connect(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	bound, err := socks5.ClientHandshake(c, socks5.SerializeAddr("", netip.IPv4Unspecified(), 0), socks5.CmdUDPAssociate, l.socksUser())
	stop()
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("the proxy does not carry UDP: %w", err)
	}
	srv := bound.UDPAddr()
	if srv == nil {
		c.Close()
		return nil, fmt.Errorf("the proxy gave no UDP address")
	}
	if srv.IP.IsUnspecified() {
		srv.IP = c.RemoteAddr().(*net.TCPAddr).IP
	}
	pc, err := lc.ListenPacket(ctx, "udp", ":0")
	if err != nil {
		c.Close()
		return nil, err
	}
	return &udpConn{PacketConn: pc, srv: srv, to: to, socks: true, assoc: c}, nil
}

// udpConn is one UDP flow inside a proxy.
type udpConn struct {
	net.PacketConn
	srv   *net.UDPAddr
	to    socks5.Addr
	socks bool     // SOCKS5 framing: three more header bytes
	assoc net.Conn // SOCKS5: the flow lives as long as this connection
}

func (u *udpConn) Write(b []byte) (int, error) {
	pkt := make([]byte, 0, 3+len(u.to)+len(b))
	if u.socks {
		pkt = append(pkt, 0, 0, 0)
	}
	pkt = append(append(pkt, u.to...), b...)
	if _, err := u.PacketConn.WriteTo(pkt, u.srv); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (u *udpConn) Read(b []byte) (int, error) {
	buf := make([]byte, len(b)+3+socks5.MaxAddrLen)
	for {
		n, _, err := u.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, err
		}
		p := buf[:n]
		if u.socks {
			if n < 3 || p[2] != 0 { // fragments are not supported
				continue
			}
			p = p[3:]
		}
		from := socks5.SplitAddr(p)
		if from == nil {
			continue
		}
		return copy(b, p[len(from):]), nil
	}
}

func (u *udpConn) RemoteAddr() net.Addr { return u.srv }

func (u *udpConn) Close() error {
	if u.assoc != nil {
		u.assoc.Close()
	}
	return u.PacketConn.Close()
}

// freePort returns a local TCP port nobody uses at the moment.
func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func waitPort(ctx context.Context, addr string, died <-chan struct{}) error {
	for {
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			return c.Close()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-died:
			return errors.New("it stopped before it was ready")
		case <-time.After(100 * time.Millisecond):
		}
	}
}
