package vpn

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xjasonlyu/tun2socks/v2/transport/shadowsocks/core"
	"github.com/xjasonlyu/tun2socks/v2/transport/socks5"
)

type fakeLink struct {
	Link
	dead   atomic.Bool
	closed atomic.Bool
}

func (f *fakeLink) Healthy() error {
	if f.dead.Load() {
		return errors.New("server gone")
	}
	return nil
}
func (f *fakeLink) Close() error { f.closed.Store(true); return nil }
func (f *fakeLink) DialContext(context.Context, string, string) (net.Conn, error) {
	a, b := net.Pipe()
	b.Close()
	return a, nil
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestRunnerFailsOverAndNeverGoesDirect(t *testing.T) {
	links := map[string]*fakeLink{"a": {}, "b": {}}
	var aBroken atomic.Bool
	r, err := NewRunner(Job{Listen: "127.0.0.1:0", Profiles: []Profile{{Name: "a"}, {Name: "b"}}}, Env{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	r.t = timing{5 * time.Millisecond, 5 * time.Millisecond, 10 * time.Millisecond}
	gate := make(chan struct{})
	r.open = func(_ context.Context, p Profile, _ Env) (Link, error) {
		if p.Name == "a" && aBroken.Load() {
			return nil, errors.New("refused")
		}
		if p.Name == "b" {
			<-gate
		}
		return links[p.Name], nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan error, 1), make(chan error, 1)
	go func() { done <- r.Run(ctx, func(e error) { ready <- e }) }()
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	if st := r.Status(); st.State != StateUp || st.Profile != "a" {
		t.Fatalf("status %+v, want a up", st)
	}

	aBroken.Store(true)
	links["a"].dead.Store(true)
	waitFor(t, "reconnecting", func() bool { return r.Status().Profile == "b" })
	if _, err := r.Dial(ctx, "tcp", "192.0.2.1:80"); err == nil {
		t.Error("a connection was opened while no link was up")
	}
	if !links["a"].closed.Load() {
		t.Error("the dead link was not closed")
	}
	close(gate)
	waitFor(t, "b", func() bool { return r.Status().State == StateUp })
	if _, err := r.Dial(ctx, "tcp", "192.0.2.1:80"); err != nil {
		t.Error(err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
	if !links["b"].closed.Load() || r.Status().State != StateDown {
		t.Error("not cleaned up after stop")
	}
}

func TestRunnerReportsFirstFailure(t *testing.T) {
	r, _ := NewRunner(Job{Listen: "127.0.0.1:0", Profiles: []Profile{{Name: "a", Tunnel: "wireguard", Body: "junk"}}}, Env{Logf: t.Logf})
	var got error
	if err := r.Run(context.Background(), func(e error) { got = e }); err == nil || got == nil {
		t.Errorf("Run = %v, ready = %v; want both to fail", err, got)
	}
}

// The helper is driven exactly as a later command would: over its socket.
func TestSessionControl(t *testing.T) {
	_, conf := testExit(t, true)
	dir, err := os.MkdirTemp("", "vpn") // t.TempDir is too long for a socket on macOS
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	body := "[Interface]\nPrivateKey=" + b64(conf.PrivateKey) + "\nAddress=10.86.0.2\n[Peer]\nPublicKey=" + b64(conf.Peers[0].PublicKey) +
		"\nEndpoint=" + conf.Peers[0].Endpoint + "\nAllowedIPs=0.0.0.0/0\n"
	in := `{"mode":"proxy","listen":"127.0.0.1:0","profiles":[{"name":"mine","tunnel":"wireguard","body":` + quoteJSON(body) + `}]}`
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	var log strings.Builder
	go func() { done <- RunHelper(context.Background(), dir, strings.NewReader(in), pw, &log) }()
	first, _ := io.ReadAll(pr)
	if strings.TrimSpace(string(first)) != "ok" {
		t.Fatalf("helper said %q", first)
	}
	st, ok := Current(dir)
	if !ok || st.State != StateUp || st.Profile != "mine" || st.Listen == "" {
		t.Fatalf("Current = %+v %v", st, ok)
	}
	if was, err := Stop(dir); !was || err != nil {
		t.Errorf("Stop = %v %v", was, err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
	if _, ok := Current(dir); ok {
		t.Error("still running after Stop")
	}
	if was, err := Stop(dir); was || err != nil {
		t.Errorf("second Stop = %v %v", was, err)
	}
	if strings.Contains(log.String(), b64(conf.PrivateKey)) {
		t.Error("the log holds the private key")
	}
}

func quoteJSON(s string) string { return `"` + strings.ReplaceAll(s, "\n", `\n`) + `"` }

func fetch(t *testing.T, l Link, url string) string {
	t.Helper()
	c := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: l.DialContext, DisableKeepAlives: true}}
	resp, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// Each proxy type must hand the name on instead of resolving it here.
func TestProxiesPassNamesOn(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello "+r.Host) }))
	defer web.Close()
	real := strings.TrimPrefix(web.URL, "http://")
	var asked atomic.Value
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		asked.Store(address)
		return net.Dial("tcp", real)
	}
	socks, err := ServeSocks("127.0.0.1:0", dial)
	if err != nil {
		t.Fatal(err)
	}
	defer socks.Close()
	connect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if want := "Basic " + base64.StdEncoding.EncodeToString([]byte("me:secret")); r.Method != "CONNECT" || r.Header.Get("Proxy-Authorization") != want {
			w.WriteHeader(407)
			return
		}
		far, _ := dial(r.Context(), "tcp", r.Host)
		near, _, _ := w.(http.Hijacker).Hijack()
		io.WriteString(near, "HTTP/1.1 200 OK\r\n\r\n")
		go relay(near, far)
	}))
	defer connect.Close()
	ciph, _ := core.PickCipher("AEAD_CHACHA20_POLY1305", nil, "secret")
	ssl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ssl.Close()
	go func() {
		for {
			c, err := ssl.Accept()
			if err != nil {
				return
			}
			go func() {
				c = ciph.StreamConn(c)
				to, err := socks5.ReadAddr(c, make([]byte, socks5.MaxAddrLen))
				if err != nil {
					c.Close()
					return
				}
				far, _ := dial(context.Background(), "tcp", to.String())
				relay(c, far)
			}()
		}
	}()

	for name, u := range map[string]string{
		"socks5":     "socks5://" + socks.Addr(),
		"http":       "http://me:secret@" + strings.TrimPrefix(connect.URL, "http://"),
		"ss":         "ss://chacha20-ietf-poly1305:secret@" + ssl.Addr().String(),
		"ss, base64": "ss://" + base64.RawURLEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:secret")) + "@" + ssl.Addr().String(),
	} {
		l, err := OpenProxy(context.Background(), u, Outbound{})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		asked.Store("")
		if got := fetch(t, l, "http://hidden.example/"); got != "hello hidden.example" {
			t.Errorf("%s: got %q", name, got)
		}
		if a := asked.Load(); a != "hidden.example:80" {
			t.Errorf("%s: the proxy was asked for %v", name, a)
		}
	}
	if _, err := OpenProxy(context.Background(), "socks5://user:topsecret@127.0.0.1:1", Outbound{}); err == nil || strings.Contains(err.Error(), "topsecret") {
		t.Errorf("dead proxy: %v", err)
	}
}

func TestProgramConfigs(t *testing.T) {
	rc, err := TorConf{Country: "de", Bridges: []string{"Bridge 192.0.2.3:443 0123456789ABCDEF"}}.torrc(filepath.Join("/", "x y"), 9)
	if err != nil || !strings.Contains(rc, "ExitNodes {de}") || !strings.Contains(rc, "Bridge 192.0.2.3:443") {
		t.Errorf("torrc: %v\n%s", err, rc)
	}
	for name, c := range map[string]TorConf{
		"newline in bridge":  {Bridges: []string{"192.0.2.3:443 A\nControlPort 9051"}},
		"bad country":        {Country: "de}\nX"},
		"missing transport":  {Bridges: []string{"obfs4 192.0.2.3:443 AAAA cert=x"}},
		"relative transport": {Bridges: []string{"obfs4 192.0.2.3:443 AAAA cert=x"}, Transport: "obfs4proxy"},
	} {
		if _, err := c.torrc("/x", 1); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, s := range []SSHConf{{Host: "-oProxyCommand=evil"}, {Host: "a b"}, {Host: "h", User: "-l"}, {Host: "h", Identity: "key"}, {Host: "h", Port: 70000}} {
		if s.Validate() == nil {
			t.Errorf("accepted %+v", s)
		}
	}
	h, _, err := hysteriaConf("server: example.com:443\nauth: x\ntun:\n  name: evil\nsocks5:\n  listen: 0.0.0.0:1\n", 77)
	if err != nil || strings.Contains(h, "evil") || strings.Contains(h, "0.0.0.0") || !strings.Contains(h, "127.0.0.1:77") {
		t.Errorf("hysteria: %v\n%s", err, h)
	}
	if err := Check("tor", "bridgez: []\n"); err == nil {
		t.Error("a misspelt setting was accepted")
	}
	if err := Check("tor", ""); err != nil {
		t.Errorf("empty Tor profile: %v", err)
	}
}

// A link that answers nothing must be given up, one that gets refusals not.
func TestStall(t *testing.T) {
	r := &Runner{link: &recordLink{}}
	for range stallMisses {
		r.note(r.link, context.DeadlineExceeded)
	}
	if r.stalled() != nil {
		t.Error("given up at once")
	}
	r.stall.since = time.Now().Add(-stallTime - time.Second)
	if r.stalled() == nil {
		t.Error("a dead link was kept")
	}
	r.note(&recordLink{asked: "old"}, nil) // an answer from the link before
	if r.stalled() == nil {
		t.Error("another link's answer counted")
	}
	r.note(r.link, errors.New("connection refused"))
	if r.stalled() != nil {
		t.Error("a refusal proves that the link works")
	}
}
