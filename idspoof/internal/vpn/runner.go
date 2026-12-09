package vpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
)

// Modes.
const (
	ModeProxy = "proxy" // a local SOCKS5 port, nothing else changes
	ModeFull  = "full"  // all traffic of this machine
)

// DefaultListen is the SOCKS5 port of proxy mode. 1080 is often taken.
const DefaultListen = "127.0.0.1:11080"

// Job is what a session is asked to do.
type Job struct {
	Profiles []Profile `json:"profiles"` // tried in order
	Mode     string    `json:"mode"`
	Listen   string    `json:"listen,omitempty"`
	// DNS is where full mode sends DNS queries: an https:// address or an IP.
	DNS string `json:"dns,omitempty"`
	// With runs tor or i2p next to the connection, for .onion or .i2p names.
	With []string `json:"with,omitempty"`
	// Through are connections opened first, in order; every profile runs
	// inside the last of them.
	Through []Profile `json:"through,omitempty"`
	// Wrap forces how WireGuard is carried: udp, quic or tls.
	Wrap string `json:"wrap,omitempty"`
	// Persona shapes the packets of a WireGuard connection in full mode.
	Persona string `json:"persona,omitempty"`
	// Kill switches the kill switch on in full mode. Confirmed skips its trial.
	Kill      bool `json:"kill,omitempty"`
	Confirmed bool `json:"confirmed,omitempty"`
}

// States of a session.
const (
	StateConnecting   = "connecting"
	StateUp           = "up"
	StateReconnecting = "reconnecting"
	StateDown         = "down"
)

// Status describes a session. It holds no secrets.
type Status struct {
	State   string    `json:"state"`
	Profile string    `json:"profile,omitempty"`
	Tunnel  string    `json:"tunnel,omitempty"`
	Mode    string    `json:"mode,omitempty"`
	Listen  string    `json:"listen,omitempty"`
	Since   time.Time `json:"since,omitempty"`
	DNS     string    `json:"dns,omitempty"`
	Persona string    `json:"persona,omitempty"`
	Kill    string    `json:"kill,omitempty"`
	With    []string  `json:"with,omitempty"`
	Through []string  `json:"through,omitempty"`
	Wrap    string    `json:"wrap,omitempty"` // how WireGuard is carried, when not plain
	Error   string    `json:"error,omitempty"`
	PID     int       `json:"pid,omitempty"`
}

// timing is shortened by tests.
type timing struct{ check, retry, maxRetry time.Duration }

// Runner keeps one session connected.
type Runner struct {
	job  Job
	env  Env
	t    timing
	open func(context.Context, Profile, Env) (Link, error)

	block   blocker
	trial   time.Duration
	confirm chan struct{}

	shape *shaper // nil in proxy mode
	names *fakeNames
	side  map[string]*sideNet // by network: onion, i2p

	mu    sync.Mutex
	link  Link
	st    Status
	stall stall
}

// stall notices a link that looks alive and carries nothing.
type stall struct {
	since  time.Time // first of an unbroken series of timeouts
	misses int
}

const (
	stallMisses = 6
	stallTime   = 45 * time.Second
)

// note records how a connection attempt through link l ended. Only timeouts
// count: a refusal has come all the way back.
func (r *Runner) note(l Link, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.link != l {
		return
	}
	if err == nil || !os.IsTimeout(err) && !errors.Is(err, context.DeadlineExceeded) {
		r.stall = stall{}
		return
	}
	if r.stall.misses++; r.stall.misses == 1 {
		r.stall.since = time.Now()
	}
}

func (r *Runner) stalled() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stall.misses >= stallMisses && time.Since(r.stall.since) > stallTime {
		return fmt.Errorf("nothing got through for %s", time.Since(r.stall.since).Round(time.Second))
	}
	return nil
}

// NewRunner prepares a session.
func NewRunner(job Job, env Env) (*Runner, error) {
	if len(job.Profiles) == 0 {
		return nil, errors.New("no profile to connect with")
	}
	if job.Mode == "" {
		job.Mode = ModeProxy
	}
	if job.Mode != ModeProxy && job.Mode != ModeFull {
		return nil, fmt.Errorf("mode must be %s or %s", ModeProxy, ModeFull)
	}
	if job.Listen == "" {
		job.Listen = DefaultListen
	}
	if job.Kill && job.Mode != ModeFull {
		return nil, errors.New("the kill switch needs full mode")
	}
	if err := CheckDNS(job.DNS); err != nil {
		return nil, err
	}
	r := &Runner{job: job, env: env, open: Open, side: map[string]*sideNet{},
		block: systemBlocker(), trial: KillTrial, confirm: make(chan struct{}, 1),
		t:  timing{5 * time.Second, 2 * time.Second, time.Minute},
		st: Status{State: StateConnecting, Mode: job.Mode, With: job.With, PID: os.Getpid()}}
	if job.Mode == ModeFull {
		r.env.Packets = true
		r.shape = &shaper{}
		if err := r.shape.set(job.Persona); err != nil {
			return nil, err
		}
		r.env.persona = r.shape
		r.st.Persona = job.Persona
		r.st.DNS = job.DNS
		if job.DNS == "" {
			r.st.DNS = DefaultDNS
		}
	}
	r.env.Wrap = job.Wrap
	if len(job.Through) > 0 {
		r.open = func(ctx context.Context, p Profile, e Env) (Link, error) { return openChain(ctx, job.Through, p, e) }
		for _, h := range job.Through {
			r.st.Through = append(r.st.Through, h.Name)
		}
	}
	nets := map[string]bool{}
	for _, p := range job.Profiles {
		if n := overlayOf(p.Tunnel); n != "" {
			nets[n] = true
		}
	}
	for _, t := range job.With {
		if t != "tor" && t != "i2p" {
			return nil, fmt.Errorf("only tor and i2p can run next to a connection, not %q", t)
		}
		n := overlayOf(t)
		if !nets[n] {
			r.side[n] = &sideNet{tunnel: t}
		}
		nets[n] = true
	}
	r.names = newFakeNames()
	r.names.networks = nets
	return r, nil
}

// Status returns the current state.
func (r *Runner) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.st
}

func (r *Runner) set(f func(*Status)) {
	r.mu.Lock()
	f(&r.st)
	r.mu.Unlock()
}

// Dial opens a connection through the current link. Without a link it fails:
// nothing ever falls back to the direct connection.
func (r *Runner) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if fakeNet.Contains(a) {
			n, ok := r.names.name(a)
			if !ok {
				return nil, errors.New("this address is no longer in use")
			}
			host = n
		} else if !goesOut(a) {
			return nil, fmt.Errorf("%s is not an address on the internet", a)
		}
	}
	ov := overlay(host)
	if ov != "" {
		address = net.JoinHostPort(host, port)
		if network != "tcp" {
			return nil, ErrNoUDP
		}
		if s := r.side[ov]; s != nil {
			return s.dial(ctx, network, address)
		}
	}
	r.mu.Lock()
	l, tunnel := r.link, r.st.Tunnel
	r.mu.Unlock()
	if l == nil {
		return nil, errors.New("the VPN is not connected at the moment")
	}
	if ov != "" && overlayOf(tunnel) != ov {
		return nil, fmt.Errorf("%s needs %s running next to this connection", host, map[string]string{"onion": "tor", "i2p": "i2p"}[ov])
	}
	c, err := l.DialContext(ctx, network, address)
	if err != nil && ctx.Err() != nil {
		err = ctx.Err() // some links report the closed socket instead
	}
	if network == "tcp" && !errors.Is(err, context.Canceled) {
		r.note(l, err)
	}
	return c, err
}

// packets returns the packet path of the current link, if it has one.
func (r *Runner) packets() *shared {
	r.mu.Lock()
	defer r.mu.Unlock()
	if l, ok := r.link.(interface{ packets() *shared }); ok {
		return l.packets()
	}
	return nil
}

// mtu fits every WireGuard profile of this session: the device keeps its size
// when the connection changes.
func (r *Runner) mtu() int {
	if len(r.job.Through) > 0 {
		return 1280 // room for the packets of the outer connections
	}
	m := tunMTU
	for _, p := range r.job.Profiles {
		if p.Tunnel == "wireguard" {
			if c, err := ParseWG(p.Body); err == nil {
				m = min(m, c.MTU)
			}
		}
	}
	return max(m, 1280)
}

// udp reports whether the current link carries UDP.
func (r *Runner) udp() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.link != nil && r.link.UDP()
}

// connect tries every profile once, starting at first, and returns the index
// of the one that works.
func (r *Runner) connect(ctx context.Context, first int) (Link, int, error) {
	var errs []error
	for i := range r.job.Profiles {
		n := (first + i) % len(r.job.Profiles)
		p := r.job.Profiles[n]
		r.set(func(s *Status) { s.Profile, s.Tunnel = p.Name, p.Tunnel })
		r.env.Logf("connecting: %s (%s)", p.Name, p.Tunnel)
		l, err := r.open(ctx, p, r.env)
		if err == nil {
			return l, n, nil
		}
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		r.env.Logf("%s failed: %v", p.Name, err)
		errs = append(errs, fmt.Errorf("%s: %w", p.Name, err))
	}
	return nil, 0, errors.Join(errs...)
}

// Run connects, serves and reconnects until ctx ends. ready is called once:
// with nil when the first connection works, or with the reason it does not,
// in which case Run returns.
func (r *Runner) Run(ctx context.Context, ready func(error)) error {
	defer r.set(func(s *Status) { s.State = StateDown })
	socks, err := ServeSocks(r.job.Listen, r.Dial)
	switch {
	case err == nil:
		defer socks.Close()
		r.set(func(s *Status) { s.Listen = socks.Addr() })
	case r.job.Mode == ModeProxy:
		ready(err)
		return err
	default:
		r.env.Logf("no SOCKS port: %v", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	var sides sync.WaitGroup
	defer func() { cancel(); sides.Wait() }()
	var dns *resolver

	cur, up := 0, false
	wait := r.t.retry
	for {
		link, n, err := r.connect(ctx, cur)
		if ctx.Err() != nil {
			if link != nil {
				link.Close()
			}
			if !up {
				ready(ctx.Err())
			}
			return nil
		}
		if err != nil {
			if !up {
				ready(err)
				return err
			}
			r.set(func(s *Status) { s.Error = err.Error() })
			r.env.Logf("no profile works, trying again in %s", wait)
			if !pause(ctx, wait) {
				return nil
			}
			wait = min(wait*2, r.t.maxRetry)
			continue
		}
		cur, wait = n, r.t.retry
		r.mu.Lock()
		r.link, r.stall = link, stall{}
		r.st.State, r.st.Since, r.st.Error = StateUp, time.Now(), ""
		r.st.Wrap = ""
		if c, ok := link.(interface{ carriedBy() string }); ok && c.carriedBy() != WrapUDP {
			r.st.Wrap = c.carriedBy()
		}
		r.mu.Unlock()
		r.env.Logf("connected: %s", r.job.Profiles[n].Name)
		if dns != nil {
			dns.reset()
		}
		if !up {
			if r.job.Mode == ModeFull {
				// The link works, so the system can be changed now.
				f := newFlows(r.Dial, r.env.Logf)
				spec, _ := parseDNS(r.job.DNS)
				dns = newResolver(spec, r.Dial, r.udp, r.names)
				if r.job.DNS == "" { // a server of the user's own is asked as told
					dns.byLink = r.resolveName
				}
				dns.logf = r.env.Logf
				if err := dns.check(ctx); err != nil {
					if overlayOf(r.job.Profiles[n].Tunnel) != "i2p" { // I2P alone reaches no DNS server
						link.Close()
						ready(err)
						return err
					}
					r.env.Logf("%v", err)
				}
				f.dns = dns
				f.accept = func(to netip.AddrPort) bool {
					return to.Port() == 53 || goesOut(to.Addr()) && !fakeNet.Contains(to.Addr()) && r.udp()
				}
				m, err := startFull(f, r.mtu(), r.packets, r.env.Logf)
				if err != nil {
					link.Close()
					ready(err)
					return err
				}
				defer m.Close()
				if err := m.settle(ctx); err != nil {
					link.Close()
					ready(err)
					return err
				}
				if r.job.Kill {
					off, err := r.armKill(ctx, m.dev)
					if err != nil {
						link.Close()
						err = fmt.Errorf("kill switch: %w", err)
						ready(err)
						return err
					}
					defer func() { cancel(); off() }()
				}
			}
			for _, s := range r.side {
				sides.Add(1)
				go func() { defer sides.Done(); r.keep(ctx, s) }()
			}
			up = true
			ready(nil)
		}

		err = r.watch(ctx, link, r.stalled)
		r.mu.Lock()
		r.link = nil
		if err != nil {
			r.st.State, r.st.Error = StateReconnecting, err.Error()
		}
		r.mu.Unlock()
		link.Close()
		if err == nil {
			return nil
		}
		r.env.Logf("connection lost: %v", err)
	}
}

// sideNet is Tor or I2P running next to the main connection.
type sideNet struct {
	tunnel string
	mu     sync.Mutex
	link   Link
}

func (s *sideNet) set(l Link) {
	s.mu.Lock()
	s.link = l
	s.mu.Unlock()
}

func (s *sideNet) dial(ctx context.Context, network, address string) (net.Conn, error) {
	s.mu.Lock()
	l := s.link
	s.mu.Unlock()
	if l == nil {
		return nil, fmt.Errorf("%s is still starting", s.tunnel)
	}
	return l.DialContext(ctx, network, address)
}

// overlayOf names the special names a connection type can reach.
func overlayOf(tunnel string) string {
	switch tunnel {
	case "tor", "tor-over-vpn":
		return "onion"
	case "i2p":
		return "i2p"
	}
	return ""
}

// keep holds a side network open. It runs inside the main connection, so the
// local network does not see it, unless that is itself Tor or I2P.
func (r *Runner) keep(ctx context.Context, s *sideNet) {
	env := r.env
	env.Via = func(ctx context.Context, network, address string) (net.Conn, error) {
		return r.Dial(ctx, network, address)
	}
	for _, p := range r.job.Profiles {
		if overlayOf(p.Tunnel) != "" {
			env.Via = nil
		}
	}
	for wait := r.t.retry; ctx.Err() == nil; wait = min(wait*2, r.t.maxRetry) {
		l, err := r.open(ctx, Profile{Name: s.tunnel, Tunnel: s.tunnel}, env)
		if err == nil {
			s.set(l)
			r.env.Logf("%s is ready", s.tunnel)
			wait = r.t.retry
			err = r.watch(ctx, l, func() error { return nil })
			s.set(nil)
			l.Close()
		}
		if err != nil && ctx.Err() == nil {
			r.env.Logf("%s: %v", s.tunnel, err)
		}
		pause(ctx, wait)
	}
}

// watch returns nil when ctx ends and an error when the link is dead.
func (r *Runner) watch(ctx context.Context, l Link, also func() error) error {
	card := ""
	if r.env.Out.uplink != nil {
		card = r.env.Out.uplink()
	}
	for pause(ctx, r.t.check) {
		if card != "" {
			if now := r.env.Out.uplink(); now != "" && now != card {
				return fmt.Errorf("this machine moved from %s to %s", card, now)
			}
		}
		if err := errors.Join(l.Healthy(), also()); err != nil {
			return err
		}
	}
	return nil
}

func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
