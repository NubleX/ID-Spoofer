package vpn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"
)

func query(t *testing.T, name string, typ dnsmessage.Type) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 4242, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET})
	q, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func parse(t *testing.T, b []byte) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(b); err != nil {
		t.Fatal(err)
	}
	if m.ID != 4242 || !m.Response {
		t.Fatalf("not an answer to this query: %+v", m.Header)
	}
	return m
}

// dohServer answers every query with 192.0.2.7 and counts them.
func dohServer(t *testing.T, seen *[]string) (*httptest.Server, DialFunc) {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m dnsmessage.Message
		if m.Unpack(b) != nil || len(m.Questions) != 1 || m.ID != 0 || r.UserAgent() != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		*seen = append(*seen, m.Questions[0].Name.String())
		w.Write(reply(m.Header, &m.Questions[0], dnsmessage.RCodeSuccess, netip.MustParseAddr("192.0.2.7")))
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	return s, func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, s.Listener.Addr().String())
	}
}

func TestResolver(t *testing.T) {
	var seen []string
	s, dial := dohServer(t, &seen)
	spec, err := parseDNS("https://example.com/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	names := newFakeNames("onion")
	r := newResolver(spec, dial, func() bool { return true }, names)
	r.tr.TLSClientConfig = s.Client().Transport.(*http.Transport).TLSClientConfig

	m := parse(t, r.answer(context.Background(), query(t, "www.example.org.", dnsmessage.TypeA)))
	if len(m.Answers) != 1 || m.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{192, 0, 2, 7} {
		t.Errorf("answer: %+v", m.Answers)
	}

	// Names of the local network and of networks that are not running must
	// never reach the server.
	for _, n := range []string{"printer.", "nas.local.", "router.lan.", "1.1.168.192.in-addr.arpa.", "9.0.20.172.in-addr.arpa.", "stats.i2p.", "i2p."} {
		if m := parse(t, r.answer(context.Background(), query(t, n, dnsmessage.TypeA))); m.RCode != dnsmessage.RCodeNameError {
			t.Errorf("%s: %v", n, m.RCode)
		}
	}
	m = parse(t, r.answer(context.Background(), query(t, "Example.Onion.", dnsmessage.TypeA)))
	if len(m.Answers) != 1 {
		t.Fatalf("onion: %+v", m)
	}
	a := netip.AddrFrom4(m.Answers[0].Body.(*dnsmessage.AResource).A)
	if n, ok := names.name(a); !ok || n != "example.onion" || !fakeNet.Contains(a) {
		t.Errorf("%s stands for %q", a, n)
	}
	if m := parse(t, r.answer(context.Background(), query(t, "example.onion.", dnsmessage.TypeAAAA))); len(m.Answers) != 0 || m.RCode != 0 {
		t.Errorf("onion AAAA: %+v", m)
	}
	if len(seen) != 1 {
		t.Errorf("the server saw %v", seen)
	}

	// A broken server gives an error at once, not silence.
	r = newResolver(spec, func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("down") }, func() bool { return true }, nil)
	if m := parse(t, r.answer(context.Background(), query(t, "www.example.org.", dnsmessage.TypeA))); m.RCode != dnsmessage.RCodeServerFailure {
		t.Errorf("broken server: %v", m.RCode)
	}
	if r.answer(context.Background(), []byte("junk")) != nil {
		t.Error("answered junk")
	}
}

func TestParseDNS(t *testing.T) {
	for _, s := range []string{"", "https://dns.example/q", "9.9.9.9", "127.0.0.1:5353", "[2620:fe::fe]:53"} {
		if err := CheckDNS(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"http://dns.example/q", "dns.example", "https://", "9.9.9.9:x"} {
		if CheckDNS(s) == nil {
			t.Errorf("%q was accepted", s)
		}
	}
	if s, _ := parseDNS("127.0.0.1"); !s.local || s.servers[0] != "127.0.0.1:53" {
		t.Errorf("local: %+v", s)
	}
}

func TestTruncate(t *testing.T) {
	q := query(t, "big.example.", dnsmessage.TypeTXT)
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 4242, Response: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("big.example."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	for range 5 {
		b.TXTResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("big.example."), Class: dnsmessage.ClassINET}, dnsmessage.TXTResource{TXT: []string{strings.Repeat("x", 200)}})
	}
	big, _ := b.Finish()
	m := parse(t, truncate(q, big))
	if !m.Truncated || len(m.Answers) != 0 {
		t.Errorf("not truncated: %+v", m.Header)
	}
	if got := truncate(q, q); !bytes.Equal(got, q) {
		t.Error("a small reply was changed")
	}
}

func TestFakeNamesReuse(t *testing.T) {
	f := newFakeNames("onion")
	first := f.address("a.onion")
	if f.address("A.onion.") != first {
		t.Error("the same name got two addresses")
	}
	f.next = 0xfffe // the next one wraps around to the first
	if f.address("b.onion") != first {
		t.Fatal("the range did not wrap")
	}
	if n, _ := f.name(first); n != "b.onion" {
		t.Errorf("%s stands for %s", first, n)
	}
	if f.address("a.onion") == first {
		t.Error("two names share an address")
	}
}

func TestGoesOut(t *testing.T) {
	for a, want := range map[string]bool{"1.1.1.1": true, "10.64.0.1": true, "2606:4700::1": true, "127.0.0.1": false, "224.0.0.251": false,
		"255.255.255.255": false, "169.254.169.254": false, "::1": false, "ff02::fb": false, "0.0.0.0": false} {
		if goesOut(netip.MustParseAddr(a)) != want {
			t.Errorf("%s: want %v", a, want)
		}
	}
}

func TestReadRoutes(t *testing.T) {
	const head = "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n"
	for name, c := range map[string]struct {
		table string
		want  uplinkRoute
	}{
		"empty":  {"", uplinkRoute{}},
		"no VPN": {"default  192.168.64.1  UGScg  en0\n127  127.0.0.1  UCS  lo0\n", uplinkRoute{card: "en0", gateway: "192.168.64.1"}},
		"two cards": {"default  10.0.0.1  UGScg  en1\ndefault  192.168.64.1  UGScIg  en0\n",
			uplinkRoute{card: "en1", gateway: "10.0.0.1"}},
		"ours": {"0/1  utun4  UScg  utun4\ndefault  192.168.64.1  UGScg  en0\ndefault  192.168.64.1  UGScIg  en0\n128.0/1  utun4  USc  utun4\n",
			uplinkRoute{card: "en0", gateway: "192.168.64.1", scoped: true, halved: true}},
		"new network": {"0/1  utun4  UScg  utun4\ndefault  10.0.0.1  UGScg  en0\ndefault  192.168.64.1  UGScIg  en0\n",
			uplinkRoute{card: "en0", gateway: "10.0.0.1", halved: true}},
		"another VPN is primary": {"default  link#20  UCSg  utun4\ndefault  192.168.64.1  UGScIg  en0\n",
			uplinkRoute{card: "en0", gateway: "192.168.64.1", scoped: true}},
	} {
		if got := readRoutes(head + c.table); got != c.want {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

// The guard must run its list when its input closes, even if steps fail.
func TestGuard(t *testing.T) {
	mark := filepath.Join(t.TempDir(), "undone")
	touch := command{Args: []string{os.Args[0], "-test.run=TestGuardStep", "--", mark}}
	b, _ := json.Marshal([]command{{Args: []string{"/does/not/exist"}}, touch})
	t.Setenv("GUARD_STEP", "1")
	pr, pw := io.Pipe()
	or, ow := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- RunGuard(pr, ow) }()
	pw.Write(append(b, '\n'))
	buf := make([]byte, 16)
	if n, _ := or.Read(buf); strings.TrimSpace(string(buf[:n])) != "ready" {
		t.Fatalf("said %q", buf[:n])
	}
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("undone too early")
	}
	pw.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(mark); err != nil {
		t.Error("the step after a failing one did not run")
	}
}

func TestGuardStep(t *testing.T) {
	if os.Getenv("GUARD_STEP") != "" {
		os.WriteFile(os.Args[len(os.Args)-1], nil, 0o600)
	}
}

// WireGuard must also work over the socket layer used on macOS and Windows.
func TestWireGuardPlainBind(t *testing.T) {
	calls := 0
	out := Outbound{Control: func(_, _ string, _ syscall.RawConn) error { calls++; return nil }}
	if _, ok := out.bind().(*plainBind); !ok {
		t.Fatal("not the plain socket layer")
	}
	echoThroughExit(t, out)
	if calls == 0 {
		t.Error("the sockets were not tied to an interface")
	}
}

func TestUDPRelay(t *testing.T) {
	srv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		b := make([]byte, 100)
		for {
			n, from, err := srv.ReadFrom(b)
			if err != nil {
				return
			}
			srv.WriteTo(append([]byte("re:"), b[:n]...), from)
		}
	}()
	r, err := relayDatagrams(srv.LocalAddr().String(), (&net.Dialer{}).DialContext)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	c, err := net.Dial("udp", r.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("hi"))
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	b := make([]byte, 100)
	if n, err := c.Read(b); err != nil || string(b[:n]) != "re:hi" {
		t.Errorf("%q %v", b[:n], err)
	}
}

func TestHysteriaVia(t *testing.T) {
	for in, want := range map[string]string{"h.example:443": "h.example 443", "h.example": "h.example 443", "h.example:20000-30000,5": "h.example 20000", "[2001:db8::1]:8443": "2001:db8::1 8443"} {
		h, p, err := firstPort(in)
		if err != nil || h+" "+p != want {
			t.Errorf("%s: %s %s %v", in, h, p, err)
		}
	}
	if _, _, err := firstPort("hysteria2://secret@h:1"); err == nil {
		t.Error("accepted a URI")
	}
	got, err := hysteriaVia("server: h.example:443\nauth: x\n", "127.0.0.1:9", "h.example")
	if err != nil || !strings.Contains(got, "127.0.0.1:9") || !strings.Contains(got, "sni: h.example") {
		t.Errorf("%v\n%s", err, got)
	}
	if got, _ = hysteriaVia("tls:\n  sni: other\n", "127.0.0.1:9", "h.example"); !strings.Contains(got, "sni: other") {
		t.Errorf("sni was overwritten:\n%s", got)
	}
}

func TestOnionIsNeverSentToTheNormalWay(t *testing.T) {
	r, err := NewRunner(Job{Profiles: []Profile{{Name: "x", Tunnel: "wireguard"}}, Mode: ModeFull}, Env{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	r.link = &recordLink{}
	r.st.Tunnel = "wireguard"
	if _, err := r.Dial(context.Background(), "tcp", "secret.onion:80"); err == nil || !strings.Contains(err.Error(), "tor") {
		t.Errorf("err = %v", err)
	}
	if r.link.(*recordLink).asked != "" {
		t.Error("the name left through the VPN")
	}
	if _, err := NewRunner(Job{Profiles: r.job.Profiles, With: []string{"ssh"}}, Env{Logf: t.Logf}); err == nil {
		t.Error("ssh was accepted as a side network")
	}
}

type recordLink struct{ asked string }

func (l *recordLink) DialContext(_ context.Context, _, a string) (net.Conn, error) {
	l.asked = a
	return nil, errors.New("recorded")
}
func (l *recordLink) UDP() bool      { return true }
func (l *recordLink) Healthy() error { return nil }
func (l *recordLink) Close() error   { return nil }

func TestKillSwitchTrial(t *testing.T) {
	arm := func(confirmed bool) (*Runner, *atomic.Bool, func()) {
		var on atomic.Bool
		r, err := NewRunner(Job{Profiles: []Profile{{Name: "x", Tunnel: "wireguard"}}, Mode: ModeFull, Kill: true, Confirmed: confirmed}, Env{Logf: t.Logf})
		if err != nil {
			t.Fatal(err)
		}
		r.trial = 100 * time.Millisecond
		r.block = blocker{on: func(tun.Device) (func(), error) {
			on.Store(true)
			return func() { on.Store(false) }, nil
		}}
		ctx, cancel := context.WithCancel(context.Background())
		off, err := r.armKill(ctx, nil)
		if err != nil || !on.Load() {
			t.Fatalf("not armed: %v", err)
		}
		return r, &on, func() { cancel(); off() }
	}
	r, on, end := arm(false)
	if r.Status().Kill != KillOnTrial {
		t.Errorf("state %q", r.Status().Kill)
	}
	time.Sleep(300 * time.Millisecond)
	if on.Load() || r.Status().Kill != "" {
		t.Error("the block stayed without a confirmation")
	}
	r.Confirm() // too late
	time.Sleep(50 * time.Millisecond)
	if r.Status().Kill != "" {
		t.Error("a late confirmation counted")
	}
	end()

	r, on, end = arm(false)
	r.Confirm()
	time.Sleep(300 * time.Millisecond)
	if !on.Load() || r.Status().Kill != KillOn {
		t.Error("a confirmed block went away")
	}
	if end(); on.Load() {
		t.Error("the block outlived the session")
	}

	if r, on, end = arm(true); r.Status().Kill != KillOn {
		t.Errorf("state %q", r.Status().Kill)
	}
	if end(); on.Load() {
		t.Error("the block outlived the session")
	}
	if _, err := NewRunner(Job{Profiles: []Profile{{Name: "x", Tunnel: "wireguard"}}, Kill: true}, Env{}); err == nil {
		t.Error("a kill switch in proxy mode was accepted")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Quad9 refuses some Tor exits. That must not leave the machine without DNS,
// and must not send queries elsewhere when the user chose the server.
func TestDNSWhenQuad9Refuses(t *testing.T) {
	q := func() []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
		out, _ := b.Finish()
		return out
	}()
	ask := func(server string, refuse func(body []byte) *http.Response) (code dnsmessage.RCode, hosts []string) {
		spec, err := parseDNS(server)
		if err != nil {
			t.Fatal(err)
		}
		r := newResolver(spec, nil, nil, nil)
		r.http.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
			hosts = append(hosts, req.URL.Host)
			body, _ := io.ReadAll(req.Body)
			if req.URL.Host != "dns.mullvad.net" {
				return refuse(body), nil
			}
			body[2] |= 0x80
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
		})
		for range 2 {
			var m dnsmessage.Message
			if err := m.Unpack(r.answer(context.Background(), q)); err != nil || m.ID != 7 {
				t.Fatalf("id %d, %v", m.ID, err)
			}
			code = m.RCode
		}
		return code, hosts
	}
	refused := func(body []byte) *http.Response {
		body[2] |= 0x80
		body[3] |= byte(dnsmessage.RCodeRefused)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}
	}
	forbidden := func([]byte) *http.Response {
		return &http.Response{StatusCode: 403, Status: "403 Forbidden", Body: http.NoBody}
	}
	want := []string{"dns.quad9.net", "dns.mullvad.net", "dns.mullvad.net"}
	for _, f := range []func([]byte) *http.Response{refused, forbidden} {
		if code, hosts := ask("", f); code != dnsmessage.RCodeSuccess || !slices.Equal(hosts, want) {
			t.Errorf("%v, asked %v", code, hosts)
		}
		if code, hosts := ask("https://dns.example/q", f); code == dnsmessage.RCodeSuccess || slices.Contains(hosts, "dns.mullvad.net") {
			t.Errorf("own server: %v, asked %v", code, hosts)
		}
	}
}
