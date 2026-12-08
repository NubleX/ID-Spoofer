package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/exitnode"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/profile"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/takeover"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/vpn"
)

// Work that asks questions of its own (SSH passwords, host keys, the kill
// switch) gets the real terminal while the interface steps aside.

type termRun struct{ *exec.Cmd }

func (t termRun) SetStdin(r io.Reader)  { t.Stdin = r }
func (t termRun) SetStdout(w io.Writer) { t.Stdout = w }
func (t termRun) SetStderr(w io.Writer) { t.Stderr = w }

func (t termRun) Run() error {
	err := t.Cmd.Run()
	if err != nil {
		fmt.Fprintf(t.Stdout, "\nThat did not work: %v\n", err)
	}
	fmt.Fprint(t.Stdout, "\nPress Enter to go back. ")
	bufio.NewReader(t.Stdin).ReadString('\n')
	return err
}

type termDoneMsg struct {
	what string
	err  error
}

// inTerminal runs another idspoof command with the same state directory.
func inTerminal(what string, args ...string) tea.Cmd {
	self, err := os.Executable()
	if err != nil {
		return func() tea.Msg { return termDoneMsg{what, err} }
	}
	all := append([]string{"--state-dir", cfg.StateDir, "--boot-config", bootConfigPath}, args...)
	return tea.Exec(termRun{exec.Command(self, all...)}, func(err error) tea.Msg { return termDoneMsg{what, err} })
}

// sideChoices is what can run next to a connection, in the order w offers it.
var sideChoices = [][]string{nil, {"tor"}, {"i2p"}, {"tor", "i2p"}}

// takesOptions reports whether kill switch and side networks apply.
func takesOptions(proto, mode string) bool {
	return proto != "" && proto != "tun2socks" && mode != "socks"
}

// autoArgs is the command that tries every saved profile in turn.
func (m tunnelModel) autoArgs() []string {
	args := []string{"vpn", "up", "auto", "--mode", vpn.ModeFull}
	if m.mode == "socks" {
		return append(args[:4], vpn.ModeProxy)
	}
	if w := sideChoices[m.side]; len(w) > 0 {
		args = append(args, "--with", strings.Join(w, ","))
	}
	if m.kill {
		args = append(args, "--kill-switch")
	}
	return args
}

// ── Exit deployment form ────────────────────────────────────────────────────

const deployPreset = "exit-deploy"

func (m mainModel) openDeploy() mainModel {
	m = m.openForm(profile.Preset{ID: deployPreset, Title: "Turn another machine into your exit", Fields: []profile.Field{
		{Key: "target", Label: "SSH login"},
		{Key: "ssh", Label: "SSH port", Optional: true},
		{Key: "port", Label: "UDP port", Default: strconv.Itoa(exitnode.DefaultPort)},
		{Key: "binary", Label: "Other build", Optional: true},
		{Key: "kernel", Label: "Keep persona", Default: "no"},
	}})
	for i, hint := range []string{
		"name of the profile (default: the host)",
		"user@host, a server or a phone with Termux (required)",
		"from your SSH config (default); Termux uses 8022",
		m.flow.inputs[3].placeholder,
		"path of an idspoof for another system or processor",
		"no (default); yes needs a Linux server and root",
	} {
		m.flow.inputs[i].placeholder = hint
		m.flow.inputs[i].width = 60
	}
	return m
}

// deployArgs checks the form and turns it into a command.
func deployArgs(name string, v map[string]string) ([]string, error) {
	if _, _, err := splitTarget(v["target"]); err != nil {
		return nil, err
	}
	args := []string{"exit", "deploy"}
	if name != "" {
		if !profile.ValidName(name) {
			return nil, fmt.Errorf("invalid profile name %q", name)
		}
		args = append(args, "--name="+name)
	}
	for _, f := range [][2]string{{"ssh", "--ssh-port="}, {"port", "--port="}} {
		s := v[f[0]]
		if s == "" {
			continue
		}
		if n, err := strconv.Atoi(s); err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("%q is not a port", s)
		}
		args = append(args, f[1]+s)
	}
	if b := v["binary"]; b != "" {
		if _, err := os.Stat(b); err != nil {
			return nil, err
		}
		args = append(args, "--binary="+b)
	}
	switch strings.ToLower(v["kernel"]) {
	case "", "n", "no":
	case "y", "yes":
		args = append(args, "--kernel")
	default:
		return nil, fmt.Errorf("keep persona: answer yes or no")
	}
	return append(args, "--", v["target"]), nil
}

func (m mainModel) submitDeploy() (tea.Model, tea.Cmd) {
	vals := map[string]string{}
	for i, f := range m.flow.preset.Fields {
		vals[f.Key] = strings.TrimSpace(m.flow.inputs[i+1].Value())
	}
	args, err := deployArgs(strings.TrimSpace(m.flow.inputs[0].Value()), vals)
	if err != nil {
		m.flow.formErr = err.Error()
		return m, nil
	}
	m.flow.kind = ovNone
	return m, inTerminal("exit deployment", args...)
}

// ── Kill switch ─────────────────────────────────────────────────────────────

// keepKill confirms the kill switch. It answers only when the helper says so,
// because its own trial may have ended a moment earlier.
func keepKill() tea.Msg {
	if err := vpn.Confirm(cfg.StateDir); err != nil {
		return noticeMsg{"the kill switch could not be confirmed: " + err.Error(), false}
	}
	for range 20 {
		if st, _ := vpn.Current(cfg.StateDir); st.Kill == vpn.KillOn {
			return noticeMsg{"changes kept; the kill switch stays on until the tunnel is stopped", true}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return noticeMsg{"too late: the kill switch is off again, the connection stays", false}
}

type noticeMsg struct {
	text string
	ok   bool
}

// ── Competing components ────────────────────────────────────────────────────

type competitorsMsg []takeover.Finding

func scanCompetitors() tea.Msg { return competitorsMsg(competitors()) }
