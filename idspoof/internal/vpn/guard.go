package vpn

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// Full mode changes the system's routes and DNS. A guard process holds the
// list of steps that undo this and runs them when the session ends, however
// it ends: the guard notices because its standard input closes. There is no
// second way to clean up, so the one that matters after a crash is the one
// that runs every day.

// GuardArg is the hidden command that runs the guard.
const GuardArg = "__vpn-guard"

// command is one program to run, with an optional script on its input.
type command struct {
	Args []string `json:"args"`
	In   string   `json:"in,omitempty"`
	// MayFail marks steps some systems cannot do, such as IPv6 ones.
	MayFail bool `json:"-"`
}

// DNSRuleArg is the hidden command behind SetDNSRule.
const DNSRuleArg = "__vpn-dnsrule"

func (c command) run() error {
	cmd := exec.Command(c.Args[0], c.Args[1:]...)
	if c.In != "" {
		cmd.Stdin = strings.NewReader(c.In)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %s", strings.Join(c.Args, " "), strings.TrimSpace(firstLine(string(out))+" ("+err.Error()+")"))
	}
	return nil
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return l
}

type guard struct {
	in  io.WriteCloser
	cmd *exec.Cmd
}

func startGuard(undo []command) (*guard, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(undo)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(self, GuardArg)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting the guard: %w", err)
	}
	fmt.Fprintf(in, "%s\n", b)
	// Nothing is changed before the guard has confirmed that it knows how to
	// undo it.
	if l, _ := bufio.NewReader(out).ReadString('\n'); strings.TrimSpace(l) != "ready" {
		in.Close()
		cmd.Process.Kill()
		cmd.Wait()
		return nil, fmt.Errorf("the guard did not start")
	}
	return &guard{in, cmd}, nil
}

// release makes the guard undo everything and waits for it.
func (g *guard) release() error {
	g.in.Close()
	done := make(chan error, 1)
	go func() { done <- g.cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(15 * time.Second):
		return fmt.Errorf("undoing the network changes takes longer than 15 seconds")
	}
}

// disarm ends the guard without undoing anything.
func (g *guard) disarm() {
	fmt.Fprintln(g.in, "disarm")
	g.in.Close()
	g.cmd.Wait()
}

// RunGuard is the body of the guard process.
func RunGuard(in io.Reader, out io.Writer) error {
	signal.Ignore(os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	r := bufio.NewReader(in)
	line, err := r.ReadBytes('\n')
	if err != nil {
		return err
	}
	var undo []command
	if err := json.Unmarshal(line, &undo); err != nil {
		return err
	}
	fmt.Fprintln(out, "ready")
	if rest, _ := io.ReadAll(r); strings.TrimSpace(string(rest)) == "disarm" {
		return nil
	}
	runAll(undo)
	return nil
}

// runAll runs every step, whether or not the one before it worked: undoing
// something that was never done is not an error.
func runAll(cmds []command) {
	for _, c := range cmds {
		c.run()
	}
}
