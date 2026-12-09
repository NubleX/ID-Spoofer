package vpn

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

func keypair(t *testing.T) (priv, pub [32]byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	copy(priv[:], k.Bytes())
	copy(pub[:], k.PublicKey().Bytes())
	return
}

func b64(k [32]byte) string { return base64.StdEncoding.EncodeToString(k[:]) }

// testExit starts an exit on this machine and returns a client config for it.
func testExit(t *testing.T, allowPrivate bool) (*Exit, *WGConf) {
	t.Helper()
	sPriv, sPub := keypair(t)
	cPriv, cPub := keypair(t)
	// The "internet" of these tests is this machine: the exit sends every
	// address to loopback, keeping the port.
	local := func(ctx context.Context, network, address string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(address)
		var d net.Dialer
		return d.DialContext(ctx, network, "127.0.0.1:"+port)
	}
	e, err := RunExit(ExitConf{PrivateKey: sPriv, AllowPrivate: allowPrivate, dial: local,
		Peers: []ExitPeer{{Name: "test", PublicKey: cPub, Address: netip.MustParseAddr("10.86.0.2")}}}, Outbound{}, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	c, err := ParseWG(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.86.0.2/32\nPostUp = touch /tmp/pwned\n\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:%d\nAllowedIPs = 0.0.0.0/0, ::/0\n", b64(cPriv), b64(sPub), e.Port))
	if err != nil {
		t.Fatal(err)
	}
	return e, c
}

// at replaces the loopback address in a URL or host:port.
func at(s, ip string) string { return strings.Replace(s, "127.0.0.1", ip, 1) }

func echoUDP(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			pc.WriteTo(b[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

// A browser on the SOCKS port reaches a web server through the WireGuard
// client and the exit, with a body large enough to need many packets.
func TestWireGuardThroughSocks(t *testing.T) { echoThroughExit(t, Outbound{}) }

func echoThroughExit(t *testing.T, out Outbound) {
	t.Helper()
	_, conf := testExit(t, true)
	if len(conf.Ignored) != 1 || conf.Ignored[0] != "PostUp" {
		t.Errorf("Ignored = %v, want PostUp", conf.Ignored)
	}
	big := strings.Repeat("0123456789abcdef", 1<<16)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, big) }))
	defer web.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	link, err := DialWG(ctx, conf, out, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if err := link.Healthy(); err != nil {
		t.Error(err)
	}

	s, err := ServeSocks("127.0.0.1:0", link.DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	d, err := proxy.SOCKS5("tcp", s.Addr(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The race detector makes the encryption very slow on some machines.
	client := http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{DialContext: d.(proxy.ContextDialer).DialContext}}
	start := time.Now()
	resp, err := client.Get(at(web.URL, "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	t.Logf("%d bytes in %s", len(body), time.Since(start).Round(time.Millisecond))
	if err != nil || string(body) != big {
		t.Fatalf("got %d bytes, %v; want %d", len(body), err, len(big))
	}

	u, err := link.DialContext(ctx, "udp", at(echoUDP(t), "198.51.100.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	u.SetDeadline(time.Now().Add(5 * time.Second))
	u.Write([]byte("ping"))
	b := make([]byte, 16)
	if n, err := u.Read(b); err != nil || string(b[:n]) != "ping" {
		t.Errorf("udp echo: %q %v", b[:n], err)
	}
}

// By default an exit must not open its own machine or network to its clients.
func TestExitRefusesPrivateAddresses(t *testing.T) {
	_, conf := testExit(t, false)
	reached := make(chan struct{}, 1)
	web := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached <- struct{}{} }))
	defer web.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	link, err := DialWG(ctx, conf, Outbound{}, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DialContext: link.DialContext}}
	for _, ip := range []string{"10.1.2.3", "192.168.1.1", "169.254.169.254"} {
		if resp, err := client.Get(at(web.URL, ip)); err == nil {
			resp.Body.Close()
			t.Errorf("reached %s through the exit", ip)
		}
	}
	select {
	case <-reached:
		t.Error("the exit opened a private address")
	default:
	}
	if resp, err := client.Get(at(web.URL, "198.51.100.1")); err != nil {
		t.Errorf("a public address failed too, so this test proves nothing: %v", err)
	} else {
		resp.Body.Close()
	}
}

func TestPublic(t *testing.T) {
	for a, want := range map[string]bool{
		"9.9.9.9": true, "2620:fe::fe": true,
		"127.0.0.1": false, "10.0.0.1": false, "192.168.1.1": false, "169.254.169.254": false,
		"100.64.0.1": false, "0.0.0.0": false, "224.0.0.1": false, "::1": false, "fe80::1": false,
		"fd00::1": false, "::ffff:127.0.0.1": false, "64:ff9b::7f00:1": false, "2002:7f00:1::": false,
	} {
		if got := public(netip.MustParseAddr(a)); got != want {
			t.Errorf("public(%s) = %v", a, got)
		}
	}
}

func TestWrongKeyFailsClearly(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the handshake timeout")
	}
	_, conf := testExit(t, true)
	conf.PrivateKey, _ = keypair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := DialWG(ctx, conf, Outbound{}, t.Logf); err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Errorf("err = %v", err)
	}
}

func TestParseWGErrors(t *testing.T) {
	k, _ := keypair(t)
	good := "[Interface]\nPrivateKey=" + b64(k) + "\nAddress=10.0.0.2\n[Peer]\nPublicKey=" + b64(k) + "\n"
	if _, err := ParseWG(good); err != nil {
		t.Fatalf("good config: %v", err)
	}
	for name, body := range map[string]string{
		"empty":       "",
		"no key":      "[Interface]\nAddress=10.0.0.2\n[Peer]\nPublicKey=" + b64(k),
		"no peer":     "[Interface]\nPrivateKey=" + b64(k) + "\nAddress=10.0.0.2",
		"bad key":     "[Interface]\nPrivateKey=abc\n",
		"obfuscated":  "[Interface]\nPrivateKey=" + b64(k) + "\nJc = 4\n",
		"bad port":    good + "Endpoint=example.com:99999\n",
		"no section":  "PrivateKey=" + b64(k),
		"unknown key": good + "Nonsense=1\n",
	} {
		if _, err := ParseWG(body); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), b64(k)) {
			t.Errorf("%s: the error shows a key: %v", name, err)
		}
	}
}

func TestSocksRefusesPublicListen(t *testing.T) {
	for _, a := range []string{"0.0.0.0:0", ":0", "192.0.2.1:1080"} {
		if s, err := ServeSocks(a, nil); err == nil {
			s.Close()
			t.Errorf("listened on %s", a)
		}
	}
}
