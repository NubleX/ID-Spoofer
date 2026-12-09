package vpn

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// child is an external program (tor, i2pd, ssh, ...) that serves a local
// SOCKS port. It never runs as root and never outlives this process.
type child struct {
	name string
	cmd  *exec.Cmd
	dead chan struct{}

	mu   sync.Mutex
	last []string // its latest output lines, for error messages
}

// childOpts are the parts that differ between programs.
type childOpts struct {
	// User runs the program as this account when we are root. Empty picks the
	// unprivileged service account.
	User string
	Env  []string
	// Line sees every output line.
	Line func(string)
}

func findProgram(names ...string) (string, error) {
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return filepath.Abs(p)
		}
	}
	return "", fmt.Errorf("%s is not installed", names[0])
}

func startChild(bin, dir string, args []string, o childOpts) (*child, error) {
	c := &child{name: filepath.Base(bin), dead: make(chan struct{})}
	c.cmd = exec.Command(bin, args...)
	c.cmd.Dir = dir
	c.cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}, o.Env...)
	if runtime.GOOS == "windows" {
		c.cmd.Env = append(os.Environ(), o.Env...)
	}
	pr, pw := io.Pipe()
	c.cmd.Stdout, c.cmd.Stderr = pw, pw
	if err := confine(c.cmd, o.User); err != nil {
		return nil, err
	}
	go func() {
		sc := bufio.NewScanner(pr)
		for sc.Scan() {
			l := strings.TrimSpace(sc.Text())
			c.mu.Lock()
			c.last = append(c.last, l)
			if len(c.last) > 5 {
				c.last = c.last[1:]
			}
			c.mu.Unlock()
			if o.Line != nil {
				o.Line(l)
			}
		}
		io.Copy(io.Discard, pr) // a very long line must not block the program
	}()
	started := make(chan error, 1)
	go func() {
		// Linux ties "die with your parent" to the thread that started the
		// child, so keep that thread until the child is gone.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		err := c.cmd.Start()
		started <- err
		if err != nil {
			close(c.dead)
			pw.Close()
			return
		}
		adopt(c.cmd)
		c.cmd.Wait()
		pw.Close()
		close(c.dead)
	}()
	if err := <-started; err != nil {
		return nil, fmt.Errorf("starting %s: %w", c.name, err)
	}
	return c, nil
}

func (c *child) tail() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return strings.Join(c.last, " / ")
}

func (c *child) alive() error {
	select {
	case <-c.dead:
		return fmt.Errorf("%s stopped: %s", c.name, c.tail())
	default:
		return nil
	}
}

func (c *child) stop() {
	select {
	case <-c.dead:
		return
	default:
	}
	terminate(c.cmd.Process)
	select {
	case <-c.dead:
	case <-time.After(3 * time.Second):
		c.cmd.Process.Kill()
		<-c.dead
	}
}

// waitReady waits for ready to be closed, the program to die, or ctx.
func (c *child) waitReady(ctx context.Context, ready <-chan struct{}) error {
	select {
	case <-ready:
		return nil
	case <-c.dead:
		return c.alive()
	case <-ctx.Done():
		c.stop()
		if t := c.tail(); t != "" {
			return fmt.Errorf("%s was not ready in time: %s", c.name, t)
		}
		return fmt.Errorf("%s was not ready in time", c.name)
	}
}

// childLink is a proxyLink whose server is our own child.
type childLink struct {
	*proxyLink
	child    *child
	res      resources
	resolves bool // Tor: names can be resolved at its exit
}

// resources are what a running child needs around it.
type resources struct {
	dir   string       // its private files
	socks *SocksServer // its way out in full mode
	udp   *udpRelay
	done  func() // last step
}

func (r resources) Close() error {
	if r.socks != nil {
		r.socks.Close()
	}
	if r.udp != nil {
		r.udp.Close()
	}
	if r.done != nil {
		r.done()
	}
	if r.dir == "" {
		return nil
	}
	return os.RemoveAll(r.dir)
}

func (l *childLink) Healthy() error { return l.child.alive() }

func (l *childLink) Close() error {
	l.child.stop()
	return l.res.Close()
}

// openChild connects to the SOCKS port of a running child.
func openChild(ctx context.Context, c *child, port int, res resources, udp bool) (Link, error) {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if err := waitPort(ctx, addr, c.dead); err != nil {
		c.stop()
		res.Close()
		if t := c.tail(); t != "" {
			err = errors.New(t)
		}
		return nil, fmt.Errorf("%s did not start: %w", c.name, err)
	}
	l, err := OpenProxy(ctx, "socks5://"+addr, Outbound{})
	if err != nil {
		c.stop()
		res.Close()
		return nil, err
	}
	p := l.(*proxyLink)
	p.udp = udp
	return &childLink{proxyLink: p, child: c, res: res}, nil
}
