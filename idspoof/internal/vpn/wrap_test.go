package vpn

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"
)

func wrapPortFree(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// wrapExit runs an exit that also takes wrapped WireGuard, and returns a
// client profile for it.
func wrapExit(t *testing.T, name string, wrap bool) Profile {
	t.Helper()
	sPriv, sPub := keypair(t)
	cPriv, cPub := keypair(t)
	local := func(ctx context.Context, network, address string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(address)
		var d net.Dialer
		return d.DialContext(ctx, network, "127.0.0.1:"+port)
	}
	c := ExitConf{PrivateKey: sPriv, AllowPrivate: true, dial: local,
		Peers: []ExitPeer{{Name: "test", PublicKey: cPub, Address: netip.MustParseAddr("10.86.0.2")}}}
	line := ""
	if wrap {
		c.WrapPort = wrapPortFree(t)
		line = WrapFor(sPriv, c.WrapPort).String() + "\n"
	}
	e, err := RunExit(c, Outbound{}, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	body := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.86.0.2/32\n\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:%d\nAllowedIPs = 0.0.0.0/0\n%s", b64(cPriv), b64(sPub), e.Port, line)
	if _, err := ParseWG(body); err != nil {
		t.Fatal(err)
	}
	return Profile{Name: name, Tunnel: "wireguard", Body: body}
}

// fetchBig downloads a megabyte through a link.
func fetchBig(t *testing.T, l Link) {
	t.Helper()
	big := strings.Repeat("0123456789abcdef", 1<<16)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, big) }))
	defer web.Close()
	client := http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{DialContext: l.DialContext}}
	resp, err := client.Get(at(web.URL, "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, err := io.ReadAll(resp.Body); err != nil || string(b) != big {
		t.Fatalf("got %d bytes, %v", len(b), err)
	}
}

func env(t *testing.T) Env { return Env{Logf: t.Logf} }

func TestWrappedWireGuard(t *testing.T) {
	p := wrapExit(t, "exit", true)
	for _, w := range []string{WrapQUIC, WrapTLS} {
		t.Run(w, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			e := env(t)
			e.Wrap = w
			l, err := Open(ctx, p, e)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			if got := l.(interface{ carriedBy() string }).carriedBy(); got != w {
				t.Errorf("carried by %s", got)
			}
			fetchBig(t, l)
		})
	}
}

func TestWrapNeedsTheExitsKey(t *testing.T) {
	p := wrapExit(t, "exit", true)
	_, other := keypair(t)
	i := strings.Index(p.Body, wrapComment)
	w, _ := parseWrap(p.Body[i:])
	p.Body = p.Body[:i] + WrapFor(other, w.Port).String() + "\n"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	e := env(t)
	e.Wrap = WrapTLS
	if l, err := Open(ctx, p, e); err == nil || !strings.Contains(err.Error(), "key") {
		if l != nil {
			l.Close()
		}
		t.Fatalf("connected to a server with another key: %v", err)
	}
}

// tcpOnly is a link like Tor: no UDP.
type tcpOnly struct{ Link }

func (tcpOnly) UDP() bool { return false }
func (l tcpOnly) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return nil, ErrNoUDP
	}
	return l.Link.DialContext(ctx, network, address)
}

func TestChains(t *testing.T) {
	// Measured on GitHub's macOS runners: without the race detector this
	// test takes 0.3 s; with it, opening TLS through the first hop takes 4
	// to 7 s instead of 3 ms, and WireGuard misses its handshake. CI runs
	// it there without the race detector instead.
	if raceOn && runtime.GOOS == "darwin" {
		t.Skip("too slow with the race detector on macOS; run without -race")
	}
	first := wrapExit(t, "phone", false)
	last := wrapExit(t, "server", true)
	// Through a tunnel loopback is dropped; the test exits send every
	// address to loopback anyway.
	last.Body = strings.Replace(last.Body, "Endpoint = 127.0.0.1", "Endpoint = 198.51.100.7", 1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	l, err := openChain(ctx, []Profile{first}, last, env(t))
	if err != nil {
		t.Fatal(err)
	}
	fetchBig(t, l)
	l.Close()

	// Through a TCP-only link WireGuard goes inside TLS by itself.
	under, err := Open(ctx, first, env(t))
	if err != nil {
		t.Fatal(err)
	}
	defer under.Close()
	tcp := tcpOnly{under}
	e := env(t)
	e.Out = Outbound{through: tcp.DialContext}
	c, _ := ParseWG(last.Body)
	l, err = dialWG(ctx, c, e)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if got := l.(interface{ carriedBy() string }).carriedBy(); got != WrapTLS {
		t.Errorf("carried by %s", got)
	}
	fetchBig(t, l)

	plain, _ := ParseWG(first.Body)
	if _, err := dialWG(ctx, plain, e); err == nil || !strings.Contains(err.Error(), "TCP only") {
		t.Errorf("plain WireGuard over TCP only: %v", err)
	}
	if _, err := openChain(ctx, []Profile{last}, last, env(t)); err == nil {
		t.Error("a connection ran through itself")
	}
}
