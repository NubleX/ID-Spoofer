package vpn

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// A session runs in its own background process so that it outlives the
// command that started it. Other commands reach it through a socket in the
// state directory, which only the owner can open.

// HelperArg is the hidden command that runs a session.
const HelperArg = "__vpn-run"

func sockPath(dir string) string { return filepath.Join(dir, "vpn.sock") }

// LogPath is the session's log file.
func LogPath(dir string) string { return filepath.Join(dir, "vpn.log") }

type request struct {
	Cmd string `json:"cmd"`
	Arg string `json:"arg,omitempty"`
}

func ask(dir, cmd string) (Status, error) { return send(dir, request{Cmd: cmd}) }

func send(dir string, q request) (Status, error) {
	c, err := net.DialTimeout("unix", sockPath(dir), 2*time.Second)
	if err != nil {
		return Status{}, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	if err := json.NewEncoder(c).Encode(q); err != nil {
		return Status{}, err
	}
	var st Status
	err = json.NewDecoder(c).Decode(&st)
	return st, err
}

// Current returns the running session, if there is one.
func Current(dir string) (Status, bool) {
	st, err := ask(dir, "status")
	return st, err == nil
}

// Confirm keeps the kill switch of the running session on.
func Confirm(dir string) error {
	_, err := ask(dir, "confirm")
	return err
}

// Stop ends the running session and waits until it has cleaned up. Without a
// session it removes a kill switch that a crashed one left.
func Stop(dir string) (bool, error) {
	if _, ok := Current(dir); !ok {
		os.Remove(sockPath(dir))
		if Blocked() {
			Unblock()
			return true, nil
		}
		return false, nil
	}
	if _, err := ask(dir, "stop"); err != nil && !errors.Is(err, io.EOF) {
		return true, fmt.Errorf("stopping the VPN: %w", err)
	}
	for i := 0; i < 100; i++ {
		if _, ok := Current(dir); !ok {
			return true, nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return true, errors.New("the VPN did not stop within 10 seconds")
}

// Start launches a session in the background and waits until it is connected.
func Start(dir string, job Job) (Status, error) {
	if st, ok := Current(dir); ok {
		return st, fmt.Errorf("already connected with %s; run `idspoof vpn down` first", st.Profile)
	}
	in, err := json.Marshal(job)
	if err != nil {
		return Status{}, err
	}
	self, err := os.Executable()
	if err != nil {
		return Status{}, err
	}
	logf, err := os.OpenFile(LogPath(dir), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return Status{}, err
	}
	defer logf.Close()
	cmd := exec.Command(self, HelperArg, "--state-dir", dir)
	cmd.Stdin = strings.NewReader(string(in)) // never on the command line: it holds keys
	cmd.Stderr = logf
	out, err := cmd.StdoutPipe()
	if err != nil {
		return Status{}, err
	}
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return Status{}, err
	}
	// The helper says one line, then closes its output.
	line, _ := bufio.NewReader(out).ReadString('\n')
	line = strings.TrimSpace(line)
	if line != "ok" {
		cmd.Process.Kill()
		cmd.Wait()
		if line == "" {
			line = "it stopped without a reason; see " + LogPath(dir)
		}
		var msg string
		if json.Unmarshal([]byte(line), &msg) == nil {
			line = msg
		}
		return Status{}, errors.New(line)
	}
	go cmd.Wait()
	st, ok := Current(dir)
	if !ok {
		return st, errors.New("the VPN stopped right after connecting; see " + LogPath(dir))
	}
	return st, nil
}

// RunHelper is the body of the background process.
func RunHelper(ctx context.Context, dir string, in io.Reader, out io.WriteCloser, logw io.Writer) error {
	say := func(err error) {
		if err == nil {
			fmt.Fprintln(out, "ok")
		} else {
			b, _ := json.Marshal(err.Error())
			fmt.Fprintln(out, string(b))
		}
		out.Close()
	}
	var job Job
	if err := json.NewDecoder(in).Decode(&job); err != nil {
		say(err)
		return err
	}
	logf := func(f string, a ...any) {
		fmt.Fprintf(logw, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(f, a...))
	}
	env := Env{Base: dir, Logf: logf}
	if job.Mode == ModeFull {
		var err error
		if env.Out, err = bypass(); err != nil {
			say(err)
			return err
		}
	}
	r, err := NewRunner(job, env)
	if err != nil {
		say(err)
		return err
	}
	if _, ok := Current(dir); ok {
		err := errors.New("another VPN session is already running")
		say(err)
		return err
	}
	os.Remove(sockPath(dir))
	l, err := net.Listen("unix", sockPath(dir))
	if err != nil {
		say(err)
		return err
	}
	defer l.Close()
	os.Chmod(sockPath(dir), 0o600)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go serveControl(l, r, cancel)
	err = r.Run(ctx, say)
	if err != nil {
		logf("stopped: %v", err)
	} else {
		logf("stopped")
	}
	return err
}

func serveControl(l net.Listener, r *Runner, stop func()) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			var q request
			if json.NewDecoder(io.LimitReader(c, 4096)).Decode(&q) != nil {
				return
			}
			if q.Cmd == "persona" {
				if err := r.SetPersona(q.Arg); err != nil {
					r.env.Logf("persona: %v", err)
				}
			}
			json.NewEncoder(c).Encode(r.Status())
			switch q.Cmd {
			case "stop":
				stop()
			case "confirm":
				r.Confirm()
			}
		}()
	}
}
