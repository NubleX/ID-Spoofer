package vpn

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// TorConf are the optional settings of a Tor profile.
type TorConf struct {
	// Bridges hide from the network that Tor is in use. Each is a bridge line
	// as handed out by bridges.torproject.org.
	Bridges []string `yaml:"bridges"`
	// Bridge picks the built-in bridges of Tor Browser: snowflake or obfs4.
	Bridge string `yaml:"bridge"`
	// Transport is the program for obfuscated bridges. Empty finds it:
	// snowflake-client, or lyrebird or obfs4proxy.
	Transport string `yaml:"transport"`
	// Country limits the exit to one country, as a two-letter code.
	Country string `yaml:"country"`
	// upstream is a local SOCKS port Tor itself must go through.
	upstream string
	// programs are the transport programs found, by kind.
	programs map[string]string
}

// transportPrograms are the programs that speak each kind of bridge.
var transportPrograms = map[string][]string{
	"snowflake": {"snowflake-client"},
	"obfs4":     {"lyrebird", "obfs4proxy"},
	"webtunnel": {"lyrebird"},
	"meek_lite": {"lyrebird", "obfs4proxy"},
}

// bridges returns the bridge lines to use.
func (t TorConf) bridges() ([]string, error) {
	if t.Bridge == "" || len(t.Bridges) > 0 {
		return t.Bridges, nil
	}
	b, ok := builtinBridges[t.Bridge]
	if !ok {
		return nil, fmt.Errorf("bridge must be snowflake or obfs4, not %q", t.Bridge)
	}
	return b, nil
}

// kinds lists the transports the bridges need.
func bridgeKinds(lines []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, l := range lines {
		f := strings.Fields(strings.TrimPrefix(strings.TrimSpace(l), "Bridge "))
		if len(f) > 0 && !strings.Contains(f[0], ":") && !seen[f[0]] {
			seen[f[0]] = true
			out = append(out, f[0])
		}
	}
	sort.Strings(out)
	return out
}

// findTransports looks up a program for every kind of bridge in use.
func (t *TorConf) findTransports() error {
	lines, err := t.bridges()
	if err != nil {
		return err
	}
	t.programs = map[string]string{}
	for _, k := range bridgeKinds(lines) {
		if t.Transport != "" {
			continue
		}
		names, ok := transportPrograms[k]
		if !ok {
			return fmt.Errorf("%s bridges need a transport program (set transport)", k)
		}
		p, err := findProgram(names...)
		if err != nil {
			return fmt.Errorf("%s bridges need %s: install it (Debian and Ubuntu: apt install %s)", k, names[0], names[0])
		}
		t.programs[k] = p
	}
	return nil
}

var (
	bridgeRe  = regexp.MustCompile(`^[A-Za-z0-9 .:,;=/+_\[\]-]{8,600}$`)
	countryRe = regexp.MustCompile(`^[a-z]{2}$`)
	pathRe    = regexp.MustCompile(`^[A-Za-z0-9 _./:\\()~-]+$`)
)

// torrc takes the data directory, which stays between sessions: Tor keeps its
// entry relays for months on purpose, because picking new ones often raises the
// chance of picking a bad one.
func (t TorConf) torrc(data string, port int) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "ClientOnly 1\nSocksPort 127.0.0.1:%d\nDataDirectory %s\nLog notice stdout\n", port, quote(data))
	// Tor leaves when we do, even after kill -9.
	fmt.Fprintf(&b, "__OwningControllerProcess %d\n", os.Getpid())
	if t.upstream != "" {
		fmt.Fprintf(&b, "Socks5Proxy %s\n", t.upstream)
	}
	if t.Country != "" {
		if !countryRe.MatchString(t.Country) {
			return "", fmt.Errorf("country must be a two-letter code such as de")
		}
		fmt.Fprintf(&b, "ExitNodes {%s}\nStrictNodes 1\n", t.Country)
	}
	lines, err := t.bridges()
	if err != nil {
		return "", err
	}
	if len(lines) > 0 {
		b.WriteString("UseBridges 1\n")
		for _, l := range lines {
			l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "Bridge "))
			if !bridgeRe.MatchString(l) {
				return "", fmt.Errorf("a bridge line has unexpected characters")
			}
			fmt.Fprintf(&b, "Bridge %s\n", l)
		}
		for _, k := range bridgeKinds(lines) {
			prog := t.Transport
			if prog == "" {
				prog = t.programs[k]
			}
			if prog == "" {
				return "", fmt.Errorf("%s bridges need a transport program (set transport)", k)
			}
			// A program found here is a full path already; one from the
			// profile must be.
			if t.Transport != "" && !filepath.IsAbs(prog) || !pathRe.MatchString(prog) {
				return "", fmt.Errorf("transport must be the full path of a program")
			}
			fmt.Fprintf(&b, "ClientTransportPlugin %s exec %s\n", k, prog)
		}
	}
	return b.String(), nil
}

func quote(p string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(p, `\`, `\\`), `"`, `\"`) + `"`
}

// OpenTor starts Tor and waits until it has built a circuit.
func OpenTor(ctx context.Context, t TorConf, e Env) (Link, error) {
	bin, err := findProgram("tor")
	if err != nil {
		return nil, err
	}
	if err := t.findTransports(); err != nil {
		return nil, err
	}
	if lines, _ := t.bridges(); len(lines) > 0 {
		e.Logf("tor: through %d %s bridges", len(lines), strings.Join(bridgeKinds(lines), ", "))
	}
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	dir, err := workDir(e.Base, "tor", "")
	if err != nil {
		return nil, err
	}
	res := resources{dir: dir}
	if res.socks, err = e.relaySocks(); err != nil {
		res.Close()
		return nil, err
	}
	if res.socks != nil {
		t.upstream = res.socks.Addr()
	}
	data, err := keepDir(e.Base, "tor", "")
	if err != nil {
		res.Close()
		return nil, err
	}
	rc, err := t.torrc(data, port)
	if err == nil {
		rc, err = handOver(dir, "torrc", rc)
	}
	if err != nil {
		res.Close()
		return nil, err
	}
	// After a crash the old Tor holds its folder until it notices that its
	// owner is gone, which takes up to 15 seconds: wait for it.
	var c *child
	for wait := time.Now().Add(30 * time.Second); ; {
		if c, err = startTor(ctx, bin, dir, rc, e); err == nil || !strings.Contains(err.Error(), "same data directory") || time.Now().After(wait) {
			break
		}
		e.Logf("tor: the previous Tor is still running, waiting for it to stop")
		select {
		case <-ctx.Done():
			res.Close()
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	if err != nil {
		res.Close()
		return nil, err
	}
	l, err := openChild(ctx, c, port, res, false)
	if cl, ok := l.(*childLink); ok {
		cl.resolves = true
	}
	return l, err
}

// startTor runs Tor until it is ready.
func startTor(ctx context.Context, bin, dir, rc string, e Env) (*child, error) {
	ready := make(chan struct{})
	var once sync.Once
	c, err := startChild(bin, dir, []string{"-f", rc, "--defaults-torrc", os.DevNull}, childOpts{Line: func(l string) {
		if Trace {
			e.Logf("tor: %s", l)
		}
		if _, p, ok := strings.Cut(l, "Bootstrapped "); ok {
			e.Logf("tor: %s", p)
			if strings.HasPrefix(p, "100%") {
				once.Do(func() { close(ready) })
			}
		}
	}})
	if err != nil {
		return nil, err
	}
	if err := c.waitReady(ctx, ready); err != nil {
		return nil, err
	}
	return c, nil
}

// I2PConf are the settings of an I2P profile.
type I2PConf struct {
	// Outproxy is a volunteer's .i2p address that forwards to the normal web,
	// for example http://exit.stormycloud.i2p. Empty: only .i2p sites work.
	Outproxy string `yaml:"outproxy"`
}

var outproxyRe = regexp.MustCompile(`^http://[a-z0-9.-]+\.i2p(:[0-9]{1,5})?/?$`)

// i2pLink sends .i2p names to the SOCKS port and everything else to the
// outproxy, if there is one.
type i2pLink struct {
	*childLink
	web Link
}

func (l *i2pLink) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(strings.ToLower(strings.TrimSuffix(host, ".")), ".i2p") {
		return l.childLink.DialContext(ctx, network, address)
	}
	if l.web == nil {
		return nil, fmt.Errorf("I2P only reaches .i2p sites; set an outproxy for the normal web")
	}
	return l.web.DialContext(ctx, network, address)
}

// i2pSeeds are the volunteer servers that give a new I2P router its first
// peers. i2pd asks one and is content with any answer, also an empty one, so
// it gets one at a time and we move on when that one was no good.
var i2pSeeds = &seeds{list: []string{
	"https://reseed-pl.i2pd.xyz/", "https://reseed-fr.i2pd.xyz/", "https://reseed.diva.exchange/", "https://reseed.onion.im/",
	"https://reseed2.i2p.net/", "https://www2.mk16.de/", "https://reseed.stormycloud.org/", "https://reseed.sahil.world/",
}, at: rand.IntN(8)}

type seeds struct {
	mu   sync.Mutex
	list []string
	at   int
}

func (s *seeds) current() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.list[s.at%len(s.list)]
}

func (s *seeds) next() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.at++
}

// seedWatch reads the output of i2pd for signs that it has nobody to talk to.
type seedWatch struct {
	start time.Time
	empty int
	alone int
	done  bool
}

func (w *seedWatch) bad(line string, now time.Time) bool {
	switch {
	case w.done:
		return false
	case strings.Contains(line, "Identity: Buffer length 0"):
		w.empty++
	case strings.Contains(line, "no peers available"):
		w.alone++
	}
	// The first minute without peers is normal.
	w.done = w.empty >= 20 || w.alone >= 60 && now.Sub(w.start) > time.Minute
	return w.done
}

// OpenI2P starts i2pd as a client that carries nobody else's traffic.
func OpenI2P(ctx context.Context, conf I2PConf, e Env) (Link, error) {
	if conf.Outproxy != "" && !outproxyRe.MatchString(conf.Outproxy) {
		return nil, fmt.Errorf("the outproxy must look like http://name.i2p")
	}
	bin, err := findProgram("i2pd")
	if err != nil {
		return nil, err
	}
	socks, err := freePort()
	if err != nil {
		return nil, err
	}
	web, err := freePort()
	if err != nil {
		return nil, err
	}
	res := resources{}
	if res.socks, err = e.relaySocks(); err != nil {
		return nil, err
	}
	var b strings.Builder
	level := "warn"
	if Trace {
		level = "info"
	}
	fmt.Fprintf(&b, "log = stdout\nloglevel = %s\nnotransit = true\nfloodfill = false\n", level)
	fmt.Fprintf(&b, "[http]\nenabled = false\n[sam]\nenabled = false\n[bob]\nenabled = false\n[i2cp]\nenabled = false\n[i2pcontrol]\nenabled = false\n")
	fmt.Fprintf(&b, "[socksproxy]\nenabled = true\naddress = 127.0.0.1\nport = %d\n", socks)
	fmt.Fprintf(&b, "[httpproxy]\nenabled = %v\naddress = 127.0.0.1\nport = %d\n", conf.Outproxy != "", web)
	if conf.Outproxy != "" {
		fmt.Fprintf(&b, "outproxy = %s\n", conf.Outproxy)
	}
	if res.socks != nil {
		// Only its TCP transport can use a proxy.
		p := "socks://" + res.socks.Addr()
		fmt.Fprintf(&b, "[ntcp2]\nenabled = true\nproxy = %s\n[ssu2]\nenabled = false\n", p)
	}
	fmt.Fprintf(&b, "[reseed]\nurls = %s\n", i2pSeeds.current())
	if res.socks != nil {
		fmt.Fprintf(&b, "proxy = socks://%s\n", res.socks.Addr())
	}
	dir, account, done, err := i2pFiles(b.String())
	if err == nil && dir == "" {
		if dir, err = workDir(e.Base, "i2p", ""); err == nil {
			res.dir = dir
			_, err = handOver(dir, "i2pd.conf", b.String())
		}
	}
	res.done = done
	if err != nil {
		res.Close()
		return nil, err
	}
	cf := filepath.Join(dir, "i2pd.conf")
	args := []string{"--conf=" + cf, "--datadir=" + dir, "--tunconf=" + filepath.Join(dir, "none.conf")}
	pid, err := i2pPidFile(account)
	if err != nil {
		res.Close()
		return nil, err
	}
	if pid != "" {
		args = append(args, "--pidfile="+pid)
	}
	for _, d := range []string{"/usr/share/i2pd/certificates", "/var/lib/i2pd/certificates", "/opt/homebrew/share/i2pd/certificates"} {
		if _, err := os.Stat(d); err == nil {
			args = append(args, "--certsdir="+d)
			break
		}
	}
	watch := seedWatch{start: time.Now()}
	kill := make(chan struct{})
	c, err := startChild(bin, dir, args, childOpts{User: account, Line: func(l string) {
		if watch.bad(l, time.Now()) {
			i2pSeeds.next()
			e.Logf("i2p: the start server gave no usable peers, starting again with another")
			close(kill)
		}
		if Trace {
			e.Logf("i2pd: %s", l)
		}
	}})
	if err != nil {
		res.Close()
		return nil, err
	}
	go func() {
		select {
		case <-kill:
			c.stop() // the session notices and starts it again
		case <-c.dead:
		}
	}()
	l, err := openChild(ctx, c, socks, res, false)
	if err != nil {
		if strings.Contains(err.Error(), "pid file") {
			err = fmt.Errorf("%w; the system's own i2pd is probably running: sudo systemctl disable --now i2pd", err)
		}
		return nil, err
	}
	out := &i2pLink{childLink: l.(*childLink)}
	if conf.Outproxy != "" {
		if out.web, err = OpenProxy(ctx, fmt.Sprintf("http://127.0.0.1:%d", web), Outbound{}); err != nil {
			l.Close()
			return nil, err
		}
	}
	e.Logf("i2p: started; the first pages can take several minutes while it finds peers")
	return out, nil
}

// SSHConf is an SSH server used as a way out.
type SSHConf struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	User     string `yaml:"user"`
	Identity string `yaml:"identity"` // private key file
	// KnownHosts pins the server's key. Without it the user's own file is
	// used. An unknown server is always refused.
	KnownHosts string `yaml:"known_hosts"`
	// RunAs is the local account whose SSH keys are used when ID-Spoofer runs
	// as root and no identity is set.
	RunAs string `yaml:"run_as"`
}

var (
	sshHostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.:-]{0,251}[A-Za-z0-9])?$`)
	sshUserRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,63}$`)
)

// Validate checks every value that reaches a command line.
func (s SSHConf) Validate() error {
	switch {
	case !sshHostRe.MatchString(s.Host):
		return fmt.Errorf("host is not a valid server name")
	case s.User != "" && !sshUserRe.MatchString(s.User):
		return fmt.Errorf("user is not a valid account name")
	case s.Port < 0 || s.Port > 65535:
		return fmt.Errorf("port must be 1-65535")
	case s.Identity != "" && !filepath.IsAbs(s.Identity):
		return fmt.Errorf("identity must be a full path")
	case s.KnownHosts != "" && !filepath.IsAbs(s.KnownHosts):
		return fmt.Errorf("known_hosts must be a full path")
	}
	return nil
}

// OpenSSH uses the system's own ssh, so agents, hardware keys and the user's
// configuration work.
func OpenSSH(ctx context.Context, s SSHConf, e Env) (Link, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	bin, err := findProgram("ssh")
	if err != nil {
		return nil, err
	}
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	dir, err := workDir(e.Base, "ssh", s.RunAs)
	if err != nil {
		return nil, err
	}
	res := resources{dir: dir}
	if res.socks, err = e.relaySocks(); err != nil {
		res.Close()
		return nil, err
	}
	args := []string{"-N", "-D", "127.0.0.1:" + strconv.Itoa(port),
		"-o", "BatchMode=yes", "-o", "ExitOnForwardFailure=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3", "-o", "ConnectTimeout=15", "-o", "ControlPath=none"}
	for opt, p := range map[string]*string{"IdentityFile": &s.Identity, "UserKnownHostsFile": &s.KnownHosts} {
		if *p == "" {
			continue
		}
		// Copy the file so the unprivileged child can read it.
		b, err := os.ReadFile(*p)
		if err != nil {
			res.Close()
			return nil, err
		}
		f, err := handOver(dir, strings.ToLower(opt), string(b))
		if err != nil {
			res.Close()
			return nil, err
		}
		args = append(args, "-o", opt+"="+f)
		if opt == "IdentityFile" {
			args = append(args, "-o", "IdentitiesOnly=yes")
		}
	}
	if res.socks != nil {
		pc, err := proxyCommand(res.socks.Addr())
		if err != nil {
			res.Close()
			return nil, err
		}
		args = append(args, "-o", pc, "-o", "ProxyUseFdpass=no")
	}
	if s.Port != 0 {
		args = append(args, "-p", strconv.Itoa(s.Port))
	}
	if s.User != "" {
		args = append(args, "-l", s.User)
	}
	env := []string{}
	for _, k := range []string{"SSH_AUTH_SOCK", "USER", "LOGNAME"} {
		if v := os.Getenv(k); v != "" && os.Geteuid() != 0 {
			env = append(env, k+"="+v)
		}
	}
	if s.Identity == "" {
		if h := homeOf(s.RunAs); h != "" {
			env = append(env, "HOME="+h)
		}
	}
	c, err := startChild(bin, dir, append(args, "--", s.Host), childOpts{User: s.RunAs, Env: env})
	if err != nil {
		res.Close()
		return nil, err
	}
	return openChild(ctx, c, port, res, false)
}

// hysteriaConf takes a user's Hysteria2 client config and leaves only a SOCKS
// port as its local side.
func hysteriaConf(body string, port int) (conf, server string, err error) {
	var m map[string]any
	if err := yaml.Unmarshal([]byte(body), &m); err != nil {
		return "", "", fmt.Errorf("the Hysteria config is not valid YAML")
	}
	if server, _ = m["server"].(string); server == "" {
		return "", "", fmt.Errorf("the Hysteria config needs a server")
	}
	for _, k := range []string{"http", "tcpForwarding", "udpForwarding", "tcpTProxy", "udpTProxy", "tcpRedirect", "tun"} {
		delete(m, k)
	}
	m["socks5"] = map[string]any{"listen": fmt.Sprintf("127.0.0.1:%d", port)}
	b, err := yaml.Marshal(m)
	return string(b), server, err
}

// hysteriaVia points a config at a local relay. The certificate is still
// checked against the real server's name.
func hysteriaVia(conf, relay, host string) (string, error) {
	var m map[string]any
	if err := yaml.Unmarshal([]byte(conf), &m); err != nil {
		return "", err
	}
	m["server"] = relay
	tls, _ := m["tls"].(map[string]any)
	if tls == nil {
		tls = map[string]any{}
	}
	if s, _ := tls["sni"].(string); s == "" {
		tls["sni"] = host
	}
	m["tls"] = tls
	b, err := yaml.Marshal(m)
	return string(b), err
}

// OpenHysteria starts the Hysteria2 client.
func OpenHysteria(ctx context.Context, body string, e Env) (Link, error) {
	bin, err := findProgram("hysteria", "hysteria2")
	if err != nil {
		return nil, err
	}
	port, err := freePort()
	if err != nil {
		return nil, err
	}
	conf, server, err := hysteriaConf(body, port)
	if err != nil {
		return nil, err
	}
	dir, err := workDir(e.Base, "hysteria", "")
	if err != nil {
		return nil, err
	}
	res := resources{dir: dir}
	if dial := e.via(); dial != nil {
		host, p, err := firstPort(server)
		if err == nil {
			res.udp, err = relayDatagrams(net.JoinHostPort(host, p), dial)
		}
		if err == nil {
			conf, err = hysteriaVia(conf, res.udp.addr(), host)
		}
		if err != nil {
			res.Close()
			return nil, err
		}
	}
	f, err := handOver(dir, "client.yaml", conf)
	if err != nil {
		res.Close()
		return nil, err
	}
	c, err := startChild(bin, dir, []string{"client", "-c", f, "--disable-update-check"}, childOpts{})
	if err != nil {
		res.Close()
		return nil, err
	}
	return openChild(ctx, c, port, res, true)
}

func homeOf(name string) string {
	if os.Geteuid() != 0 {
		h, _ := os.UserHomeDir()
		return h
	}
	if name == "" {
		return ""
	}
	return lookupHome(name)
}
