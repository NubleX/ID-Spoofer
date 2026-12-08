package vpn

import (
	"context"
	"errors"
	"fmt"
	"net"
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

	mu   sync.Mutex
	link Link
	st   Status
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
	if job.Mode == ModeFull {
		return nil, errors.New("full mode is not ready yet; use --mode proxy")
	}
	if job.Listen == "" {
		job.Listen = DefaultListen
	}
	return &Runner{job: job, env: env, open: Open,
		t:  timing{5 * time.Second, 2 * time.Second, time.Minute},
		st: Status{State: StateConnecting, Mode: job.Mode, PID: os.Getpid()}}, nil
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
	r.mu.Lock()
	l := r.link
	r.mu.Unlock()
	if l == nil {
		return nil, errors.New("the VPN is not connected at the moment")
	}
	return l.DialContext(ctx, network, address)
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
	if err != nil {
		ready(err)
		return err
	}
	defer socks.Close()
	r.set(func(s *Status) { s.Listen = socks.Addr() })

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
		r.link = link
		r.st.State, r.st.Since, r.st.Error = StateUp, time.Now(), ""
		r.mu.Unlock()
		r.env.Logf("connected: %s", r.job.Profiles[n].Name)
		if !up {
			up = true
			ready(nil)
		}

		err = r.watch(ctx, link)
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

// watch returns nil when ctx ends and an error when the link is dead.
func (r *Runner) watch(ctx context.Context, l Link) error {
	for pause(ctx, r.t.check) {
		if err := l.Healthy(); err != nil {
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
