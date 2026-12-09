package vpn

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// In full mode every DNS query of this machine ends here, whichever server it
// was meant for, and leaves through the tunnel, encrypted by default.

// DefaultDNS is Quad9, a Swiss non-profit. Its address is fixed so that no
// lookup is needed to find it.
const DefaultDNS = "https://dns.quad9.net/dns-query"

// secondDNS is Mullvad's free public DNS. It stands in when Quad9 turns an exit
// away, which happens to Tor exits that others have abused. It is never used
// next to a server the user chose.
const secondDNS = "https://dns.mullvad.net/dns-query"

var knownDNS = map[string]string{"dns.quad9.net": "9.9.9.9", "dns.mullvad.net": "194.242.2.2"}

const dnsTimeout = 10 * time.Second

// Addresses on the tunnel device. 198.18.0.0/15 is reserved for tests and
// used by nobody on the internet.
var (
	tunAddr4 = netip.MustParseAddr("198.18.0.1")
	tunDNS   = netip.MustParseAddr("198.18.0.2")
	tunAddr6 = netip.MustParseAddr("fd1d:5f00::1")
	fakeNet  = netip.MustParsePrefix("198.19.0.0/16")
)

// CheckDNS validates the DNS setting.
func CheckDNS(s string) error { _, err := parseDNS(s); return err }

type dnsSpec struct {
	url     string   // DNS over HTTPS
	servers []string // host:port, plain
	local   bool     // servers are on this machine
}

func parseDNS(s string) (dnsSpec, error) {
	if s == "" {
		s = DefaultDNS
	}
	if strings.HasPrefix(s, "https://") {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" {
			return dnsSpec{}, errors.New("the DNS address must look like https://dns.example/dns-query")
		}
		return dnsSpec{url: s}, nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return dnsSpec{}, errors.New("DNS must be an https:// address or an IP address")
		}
		ap = netip.AddrPortFrom(a, 53)
	}
	return dnsSpec{servers: []string{ap.String()}, local: ap.Addr().IsLoopback()}, nil
}

// resolver answers DNS queries.
type resolver struct {
	spec  dnsSpec
	dial  DialFunc // through the tunnel
	udp   func() bool
	names *fakeNames
	http  *http.Client
	tr    *http.Transport
	logf  Logf

	// byLink resolves A records through the connection itself (Tor). It
	// returns errors.ErrUnsupported when the link cannot.
	byLink func(context.Context, string) (netip.Addr, error)

	mu     sync.Mutex
	logged time.Time
	second bool // Quad9 turned this exit away
}

func newResolver(spec dnsSpec, dial DialFunc, udp func() bool, names *fakeNames) *resolver {
	r := &resolver{spec: spec, dial: dial, udp: udp, names: names}
	if spec.url != "" {
		r.tr = &http.Transport{
			ForceAttemptHTTP2: true, MaxIdleConns: 4, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: dnsTimeout,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				if h, p, err := net.SplitHostPort(address); err == nil && knownDNS[h] != "" {
					address = net.JoinHostPort(knownDNS[h], p)
				}
				return dial(ctx, "tcp", address)
			},
		}
		r.http = &http.Client{Transport: r.tr, Timeout: dnsTimeout}
	}
	return r
}

// check asks the server for the root of all names, which every server knows.
// It runs before the system is changed, so a server that does not answer is
// an error message and not a machine without DNS.
func (r *resolver) check(ctx context.Context) error {
	if r.byLink != nil {
		// Tor's first answer can take a while after it starts; the DNS
		// server is the fallback, as when resolving.
		for range 3 {
			if _, err := r.byLink(ctx, "torproject.org"); err == nil || errors.Is(err, errors.ErrUnsupported) || ctx.Err() != nil {
				if err == nil {
					return nil
				}
				break
			}
		}
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET})
	q, err := b.Finish()
	if err != nil {
		return err
	}
	for range 3 {
		if _, err = r.exchange(ctx, q); err == nil || ctx.Err() != nil {
			break
		}
		r.reset()
	}
	if err != nil {
		return fmt.Errorf("the DNS server does not answer through this connection: %w", err)
	}
	return nil
}

// lookup4 returns the first IPv4 address of a name.
func (r *resolver) lookup4(ctx context.Context, host string) (netip.Addr, error) {
	defer r.reset()
	n, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return netip.Addr{}, err
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	q, err := b.Finish()
	if err != nil {
		return netip.Addr{}, err
	}
	out, err := r.exchange(ctx, q)
	if err != nil {
		return netip.Addr{}, err
	}
	var m dnsmessage.Message
	if err := m.Unpack(out); err != nil {
		return netip.Addr{}, err
	}
	for _, a := range m.Answers {
		if v, ok := a.Body.(*dnsmessage.AResource); ok {
			return netip.AddrFrom4(v.A), nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%s has no address", host)
}

// complain logs a failure, at most every ten seconds and without the name
// that was looked up.
func (r *resolver) complain(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.logf != nil && err != nil && time.Since(r.logged) > 10*time.Second {
		r.logged = time.Now()
		r.logf("DNS: %v", err)
	}
}

// reset drops connections that belong to a link that is gone.
func (r *resolver) reset() {
	if r.tr != nil {
		r.tr.CloseIdleConnections()
	}
}

// localOnly are names that mean something only on this network. Asking a
// public server about them would tell it what is here.
func localOnly(name string) bool {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	if n == "" {
		return false
	}
	if !strings.Contains(n, ".") {
		return true
	}
	for _, s := range []string{".local", ".localhost", ".lan", ".home", ".internal", ".home.arpa", ".fritz.box",
		".10.in-addr.arpa", ".168.192.in-addr.arpa", ".254.169.in-addr.arpa", ".127.in-addr.arpa", ".d.f.ip6.arpa", ".c.f.ip6.arpa", ".8.e.f.ip6.arpa"} {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	for i := 16; i < 32; i++ {
		if strings.HasSuffix(n, fmt.Sprintf(".%d.172.in-addr.arpa", i)) {
			return true
		}
	}
	return false
}

// Trace logs every DNS query with its name. Off unless IDSPOOF_TRACE is set,
// because the log is then a list of the sites somebody visited.
var Trace = os.Getenv("IDSPOOF_TRACE") != ""

// answer handles one query and always returns a reply, or nil for garbage.
func (r *resolver) answer(ctx context.Context, q []byte) []byte {
	if !Trace || r.logf == nil {
		return r.resolve(ctx, q)
	}
	start := time.Now()
	out := r.resolve(ctx, q)
	var ask, got dnsmessage.Message
	ask.Unpack(q)
	err := got.Unpack(out)
	r.logf("trace: %v -> %v, %d answers, %s, %v", ask.Questions, got.RCode, len(got.Answers), time.Since(start).Round(time.Millisecond), err)
	return out
}

func (r *resolver) resolve(ctx context.Context, q []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil || h.Response {
		return nil
	}
	question, err := p.Question()
	if err != nil {
		return reply(h, nil, dnsmessage.RCodeFormatError, netip.Addr{})
	}
	name := question.Name.String()
	if network := overlay(name); network != "" {
		if r.names == nil || !r.names.has(network) {
			return reply(h, &question, dnsmessage.RCodeNameError, netip.Addr{})
		}
		if question.Type != dnsmessage.TypeA {
			return reply(h, &question, dnsmessage.RCodeSuccess, netip.Addr{})
		}
		return reply(h, &question, dnsmessage.RCodeSuccess, r.names.address(name))
	}
	if localOnly(name) {
		return reply(h, &question, dnsmessage.RCodeNameError, netip.Addr{})
	}
	if r.byLink != nil {
		if out, ok := r.viaLink(ctx, h, &question); ok {
			return out
		}
	}
	for range 2 { // a kept connection may have died without a word
		var out []byte
		if out, err = r.exchange(ctx, q); err == nil && len(out) >= 12 {
			copy(out[:2], q[:2])
			return out
		}
		r.reset()
		if ctx.Err() != nil {
			break
		}
	}
	r.complain(err)
	return reply(h, &question, dnsmessage.RCodeServerFailure, netip.Addr{})
}

// viaLink answers through the connection when it resolves names itself. It
// gives IPv4 only: the tunnel carries no IPv6, and asking for it would wait
// for a DNS server for nothing.
func (r *resolver) viaLink(ctx context.Context, h dnsmessage.Header, q *dnsmessage.Question) ([]byte, bool) {
	// The root is asked only to see that DNS answers, as the system check
	// does; Tor cannot ask it, so an empty answer says that it works.
	if q.Name.String() == "." {
		if _, err := r.byLink(ctx, "torproject.org"); err != nil {
			return nil, false
		}
		return reply(h, q, dnsmessage.RCodeSuccess, netip.Addr{}), true
	}
	switch q.Type {
	case dnsmessage.TypeA:
	case dnsmessage.TypeAAAA, dnsmessage.TypeHTTPS, dnsmessage.TypeSVCB:
		if _, err := r.byLink(ctx, "."); errors.Is(err, errors.ErrUnsupported) {
			return nil, false
		}
		return reply(h, q, dnsmessage.RCodeSuccess, netip.Addr{}), true
	default:
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	a, err := r.byLink(ctx, strings.TrimSuffix(q.Name.String(), "."))
	switch {
	case errors.Is(err, errors.ErrUnsupported):
		return nil, false
	case errors.Is(err, errNoSuchName):
		return reply(h, q, dnsmessage.RCodeNameError, netip.Addr{}), true
	case err != nil: // Tor is still building circuits: the DNS server may answer
		return nil, false
	case !a.Is4():
		return reply(h, q, dnsmessage.RCodeSuccess, netip.Addr{}), true
	}
	return reply(h, q, dnsmessage.RCodeSuccess, a), true
}

func reply(h dnsmessage.Header, q *dnsmessage.Question, code dnsmessage.RCode, a netip.Addr) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired, RecursionAvailable: true, RCode: code})
	b.EnableCompression()
	if q != nil {
		b.StartQuestions()
		b.Question(*q)
		if a.IsValid() {
			b.StartAnswers()
			b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60}, dnsmessage.AResource{A: a.As4()})
		}
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

func (r *resolver) exchange(ctx context.Context, q []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()
	if r.http != nil {
		r.mu.Lock()
		second := r.second
		r.mu.Unlock()
		if second {
			return r.post(ctx, secondDNS, q)
		}
		out, err := r.post(ctx, r.spec.url, q)
		if r.spec.url != DefaultDNS || !turnedAway(out, err) {
			return out, err
		}
		other, err2 := r.post(ctx, secondDNS, q)
		if err2 != nil || turnedAway(other, nil) {
			return out, err
		}
		r.mu.Lock()
		r.second = true
		r.mu.Unlock()
		if r.logf != nil {
			r.logf("DNS: Quad9 refuses this exit, using dns.mullvad.net")
		}
		return other, nil
	}
	dial := r.dial
	if r.spec.local {
		dial = (&net.Dialer{}).DialContext
	}
	var err error
	for _, s := range r.spec.servers {
		var out []byte
		if r.spec.local || r.udp() {
			if out, err = exchangeUDP(ctx, dial, s, q); err == nil && out[2]&2 == 0 {
				return out, nil
			}
		}
		if out, err = exchangeTCP(ctx, dial, s, q); err == nil {
			return out, nil
		}
	}
	return nil, err
}

// errDNSStatus is a DNS server that answered, but not with an answer.
type errDNSStatus string

func (e errDNSStatus) Error() string { return "the DNS server answered " + string(e) }

// turnedAway reports whether the server works but refuses to serve us.
func turnedAway(out []byte, err error) bool {
	if err != nil {
		return errors.As(err, new(errDNSStatus))
	}
	return len(out) >= 12 && dnsmessage.RCode(out[3]&15) == dnsmessage.RCodeRefused
}

// post asks over HTTPS.
func (r *resolver) post(ctx context.Context, server string, q []byte) ([]byte, error) {
	// RFC 8484: the ID is zero so that replies can be cached.
	body := append([]byte{0, 0}, q[2:]...)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "")
	resp, err := r.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errDNSStatus(resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 65535))
}

func exchangeUDP(ctx context.Context, dial DialFunc, server string, q []byte) ([]byte, error) {
	c, err := dial(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	buf := make([]byte, 65535)
	for range 3 {
		if _, err = c.Write(q); err != nil {
			return nil, err
		}
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		var n int
		if n, err = c.Read(buf); err == nil && n >= 12 && bytes.Equal(buf[:2], q[:2]) {
			return buf[:n], nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if err == nil {
		err = errors.New("the DNS server sent nonsense")
	}
	return nil, err
}

func exchangeTCP(ctx context.Context, dial DialFunc, server string, q []byte) ([]byte, error) {
	c, err := dial(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(dnsTimeout))
	if err := writeDNS(c, q); err != nil {
		return nil, err
	}
	out, err := readDNS(c)
	if err == nil && len(out) < 12 {
		err = errors.New("the DNS server sent nonsense")
	}
	return out, err
}

func writeDNS(w io.Writer, m []byte) error {
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...))
	return err
}

func readDNS(r io.Reader) ([]byte, error) {
	var n uint16
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

// truncate shortens a reply that does not fit into the client's UDP packet.
// The client then asks again over TCP.
func truncate(q, out []byte) []byte {
	limit := 512
	var p dnsmessage.Parser
	if _, err := p.Start(q); err == nil && p.SkipAllQuestions() == nil && p.SkipAllAnswers() == nil && p.SkipAllAuthorities() == nil {
		for {
			h, err := p.AdditionalHeader()
			if err != nil {
				break
			}
			if h.Type == dnsmessage.TypeOPT {
				limit = max(limit, min(int(h.Class), 1232))
			}
			if p.SkipAdditional() != nil {
				break
			}
		}
	}
	if len(out) <= limit {
		return out
	}
	var op dnsmessage.Parser
	h, err := op.Start(out)
	if err != nil {
		return nil
	}
	question, err := op.Question()
	if err != nil {
		return nil
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Truncated: true, RecursionDesired: true, RecursionAvailable: true, RCode: h.RCode})
	b.StartQuestions()
	b.Question(question)
	short, _ := b.Finish()
	return short
}

// serveUDP answers the queries of one socket on this machine.
func (r *resolver) serveUDP(c net.Conn) {
	defer c.Close()
	var wg sync.WaitGroup
	defer wg.Wait() // answers still under way need the socket
	buf := make([]byte, 4096)
	for {
		c.SetReadDeadline(time.Now().Add(dnsTimeout))
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		q := append([]byte(nil), buf[:n]...)
		wg.Add(1)
		go func() { // one slow name must not hold up the others
			defer wg.Done()
			if out := r.answer(context.Background(), q); out != nil {
				c.Write(truncate(q, out))
			}
		}()
	}
}

func (r *resolver) serveTCP(c net.Conn) {
	defer c.Close()
	for {
		c.SetDeadline(time.Now().Add(30 * time.Second))
		q, err := readDNS(c)
		if err != nil {
			return
		}
		out := r.answer(context.Background(), q)
		if out == nil || writeDNS(c, out) != nil {
			return
		}
	}
}

// overlay names the network a special name belongs to, or "".
func overlay(name string) string {
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	for _, s := range []string{"onion", "i2p"} {
		if n == s || strings.HasSuffix(n, "."+s) {
			return s
		}
	}
	return ""
}

// fakeNames gives .onion and .i2p names an address to connect to. The address
// is turned back into the name before anything leaves this machine.
type fakeNames struct {
	networks map[string]bool
	mu       sync.Mutex
	next     uint16
	byName   map[string]netip.Addr
	byAddr   map[netip.Addr]string
}

func newFakeNames(networks ...string) *fakeNames {
	f := &fakeNames{networks: map[string]bool{}, byName: map[string]netip.Addr{}, byAddr: map[netip.Addr]string{}}
	for _, n := range networks {
		f.networks[n] = true
	}
	return f
}

func (f *fakeNames) has(network string) bool { return f.networks[network] }

func (f *fakeNames) address(name string) netip.Addr {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	f.mu.Lock()
	defer f.mu.Unlock()
	if a, ok := f.byName[name]; ok {
		return a
	}
	f.next++
	if f.next == 0 || f.next == 0xffff {
		f.next = 1
	}
	b := fakeNet.Addr().As4()
	binary.BigEndian.PutUint16(b[2:], f.next)
	a := netip.AddrFrom4(b)
	delete(f.byName, f.byAddr[a]) // the oldest name makes room
	f.byName[name], f.byAddr[a] = a, name
	return a
}

func (f *fakeNames) name(a netip.Addr) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.byAddr[a]
	return n, ok
}
