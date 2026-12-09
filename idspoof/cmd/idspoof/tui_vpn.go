package main

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/exitnode"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/profile"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/takeover"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/tunnel"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/vpn"
)

// Work that asks questions of its own (SSH passwords, host keys, the kill
// switch) gets the real terminal while the interface steps aside.

type termRun struct {
	*exec.Cmd
	what string
}

func (t termRun) SetStdin(r io.Reader)  { t.Stdin = r }
func (t termRun) SetStdout(w io.Writer) { t.Stdout = w }
func (t termRun) SetStderr(w io.Writer) { t.Stderr = w }

func (t termRun) Run() error {
	fmt.Fprintf(t.Stdout, "\n%s. This can take a moment; Ctrl+C stops it.\n\n", t.what)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt) // Ctrl+C is for the command, not for us
	defer signal.Stop(stop)
	err := t.Cmd.Run()
	if err != nil {
		fmt.Fprintf(t.Stdout, "\nThat did not work: %v\n", err)
	}
	fmt.Fprint(t.Stdout, "\nPress Enter to go back. ")
	bufio.NewReader(t.Stdin).ReadString('\n')
	return err
}

type termDoneMsg struct {
	what  string
	err   error
	exits bool // go back to the list of exits
}

// inTerminal runs another idspoof command with the same state directory.
func inTerminal(what string, args ...string) tea.Cmd {
	self, err := os.Executable()
	if err != nil {
		return func() tea.Msg { return termDoneMsg{what: what, err: err} }
	}
	all := append([]string{"--state-dir", cfg.StateDir, "--boot-config", bootConfigPath}, args...)
	return tea.Exec(termRun{exec.Command(self, all...), "idspoof " + strings.Join(args, " ")}, func(err error) tea.Msg {
		return termDoneMsg{what: what, err: err, exits: args[0] == "exit"}
	})
}

// sideChoices is what can run next to a connection, in the order w offers it.
var sideChoices = [][]string{nil, {"tor"}, {"i2p"}, {"tor", "i2p"}}

// wrapChoices are the ways h offers to carry WireGuard.
var (
	wrapChoices = []string{"", vpn.WrapUDP, vpn.WrapQUIC, vpn.WrapTLS}
	wrapNames   = []string{"what works", "plain UDP", "inside QUIC", "inside TLS"}
)

// nextVia is the next connection the tunnel can run through: tor, then every
// saved profile but the one in use.
func (m tunnelModel) nextVia(proto string) string {
	choices := []string{"", "tor"}
	cur := ""
	if p := m.pickedProfile(proto); p != nil {
		cur = p.Name
	}
	for _, p := range m.profiles {
		if p.Name != cur {
			choices = append(choices, p.Name)
		}
	}
	for i, c := range choices {
		if c == m.via {
			return choices[(i+1)%len(choices)]
		}
	}
	return ""
}

// hops is the connection to run through, for the start.
func (m tunnelModel) hops() []tunnel.Hop {
	switch m.via {
	case "":
		return nil
	case "tor", "i2p":
		return []tunnel.Hop{{Name: m.via, Tunnel: m.via}}
	}
	if i := indexOf(m.profiles, m.via); i >= 0 {
		p := m.profiles[i]
		return []tunnel.Hop{{Name: p.Name, Tunnel: p.Tunnel, Config: p.ConfigPath}}
	}
	return nil
}

// takesOptions reports whether kill switch and side networks apply.
func takesOptions(proto, mode string) bool {
	return proto != "" && proto != "tun2socks" && mode != "socks"
}

// autoArgs is the command that tries every saved profile in turn.
func (m tunnelModel) autoArgs() []string { return m.upArgs("auto") }

// exitArgs connects to an exit, with SSH in reserve.
func (m tunnelModel) exitArgs(name string) []string {
	for _, p := range m.profiles {
		if p.Name == name+"-ssh" {
			return m.upArgs(name, p.Name)
		}
	}
	return m.upArgs(name)
}

func (m tunnelModel) upArgs(names ...string) []string {
	args := append([]string{"vpn", "up"}, names...)
	if m.mode == "socks" {
		return m.routeArgs(append(args, "--mode", vpn.ModeProxy))
	}
	args = append(args, "--mode", vpn.ModeFull)
	if w := sideChoices[m.side]; len(w) > 0 {
		args = append(args, "--with", strings.Join(w, ","))
	}
	if m.kill {
		args = append(args, "--kill-switch")
	}
	return m.routeArgs(args)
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
		"found or downloaded by itself; or the path of a build",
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

// ── Exits overlay ───────────────────────────────────────────────────────────

const movePreset = "exit-move"

type exitStateMsg struct{ name, state string }

// openExits lists the installed exits and asks each how it is. With nothing to
// list it goes straight to the form.
func (m mainModel) openExits() (mainModel, tea.Cmd) {
	f := &m.flow
	f.exits = readExits(cfg.StateDir)
	f.adoptN = len(adoptable(callerState()))
	f.armed, f.exitNote = "", ""
	m.scroll = 0
	if len(f.exits) == 0 && f.adoptN == 0 {
		return m.openDeploy(), nil
	}
	f.pcursor = min(f.pcursor, max(len(f.exits)-1, 0))
	f.kind = ovExits
	return m, m.askExits()
}

func (m *mainModel) askExits() tea.Cmd {
	m.flow.exitStates = map[string]string{}
	var cmds []tea.Cmd
	for _, k := range m.flow.exits {
		cmds = append(cmds, func() tea.Msg { return exitStateMsg{k.Name, exitState(k, true)} })
	}
	return tea.Batch(cmds...)
}

func (m mainModel) updateExits(key string) (tea.Model, tea.Cmd) {
	f := &m.flow
	var cur knownExit
	if f.pcursor < len(f.exits) {
		cur = f.exits[f.pcursor]
	}
	key = strings.ToLower(key)
	if key != "r" {
		f.armed = ""
	}
	f.exitNote = ""
	switch key {
	case "esc", "q", "e":
		f.kind = ovNone
		return m, nil
	case "up", "k":
		f.pcursor = max(f.pcursor-1, 0)
		return m, nil
	case "down", "j":
		f.pcursor = min(f.pcursor+1, max(len(f.exits)-1, 0))
		return m, nil
	case "n":
		return m.openDeploy(), nil
	case "i":
		if f.adoptN == 0 {
			f.exitNote = "there is nothing to bring over"
			return m, nil
		}
		names, err := adoptFrom(callerState())
		m.tunnel.reload()
		m, cmd := m.openExits()
		m.flow.exitNote = "brought over " + strings.Join(names, ", ")
		if err != nil {
			m.flow.exitNote = "not everything was brought over: " + err.Error()
		}
		return m, cmd
	case "c", "s", "a", "r", "enter":
	default:
		return m, nil
	}
	if cur.Name == "" {
		f.exitNote = "there is no exit here yet: press i to bring yours over, or n for a new one"
		return m, nil
	}
	switch key {
	case "enter":
		f.kind = ovNone
		return m, inTerminal("connection", m.tunnel.exitArgs(cur.Name)...)
	case "c":
		cmd := m.askExits()
		return m, cmd
	case "s":
		return m, inTerminal("exit start", "exit", "start", cur.Name)
	case "a":
		m = m.openForm(profile.Preset{ID: movePreset, Title: "New address of " + cur.Name, Fields: []profile.Field{{Key: "ssh", Label: "SSH port", Optional: true}}})
		m.flow.armed = cur.Name
		m.flow.labels[0] = "Address"
		m.flow.inputs[0].placeholder = "was " + cur.Target + " (required)"
		m.flow.inputs[1].placeholder = "unchanged (default)"
		m.flow.gens = []string{"", ""}
	case "r":
		if f.armed != cur.Name {
			f.armed = cur.Name
			f.exitNote = "press r again to uninstall " + cur.Name + " and delete its profiles"
			return m, nil
		}
		return m, inTerminal("exit removal", "exit", "remove", cur.Name)
	}
	return m, nil
}

func (m mainModel) submitMove() (tea.Model, tea.Cmd) {
	addr, port := strings.TrimSpace(m.flow.inputs[0].Value()), strings.TrimSpace(m.flow.inputs[1].Value())
	args := []string{"exit", "move"}
	if _, _, err := splitTarget(addr); err != nil || strings.Contains(addr, "@") {
		m.flow.formErr = "enter an address or host name"
		return m, nil
	}
	if port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			m.flow.formErr = fmt.Sprintf("%q is not a port", port)
			return m, nil
		}
		args = append(args, "--ssh-port="+port)
	}
	m.flow.kind = ovNone
	return m, inTerminal("exit address", append(args, "--", m.flow.armed, addr)...)
}

func (m mainModel) viewExits(w int) string {
	var b strings.Builder
	b.WriteString(sPanelTitle.Render("Your exits") + "\n\n")
	for i, k := range m.flow.exits {
		where := k.Target
		if k.SSHPort != 0 {
			where += fmt.Sprintf(" port %d", k.SSHPort)
		}
		st, mark := sUnchecked, "  "
		if i == m.flow.pcursor {
			st, mark = sCursor, "\u25b8 "
		}
		state, known := m.flow.exitStates[k.Name]
		shown := sFail.Render("no answer")
		switch {
		case !known:
			shown = sTableDim.Render("asking...")
		case state == exitnode.StateRunning:
			shown = sOK.Render(state)
		case state == exitnode.StateStopped:
			shown = sWarn.Render(state + ": press s")
		}
		b.WriteString(columns("%-20s %-28s %s\n", st.Render(mark+k.Name), sTableDim.Render(where), shown))
		if why, bad := strings.CutPrefix(state, exitSilent); bad {
			for _, l := range wrapLines([]string{"    " + why}, w-6) {
				b.WriteString(sTableDim.Render(l) + "\n")
			}
		}
	}
	if len(m.flow.exits) == 0 {
		b.WriteString(sTableDim.Render("none yet") + "\n")
	}
	b.WriteString("\n")
	if m.flow.pcursor < len(m.flow.exits) {
		for _, l := range wrapLines(exitNotes(m.flow.exits[m.flow.pcursor]), w-6) {
			b.WriteString(sTableDim.Render(l) + "\n")
		}
	}
	if m.flow.adoptN > 0 {
		b.WriteString(sWarn.Render(fmt.Sprintf("%d profiles made without sudo are not here yet: press i to bring them over", m.flow.adoptN)) + "\n")
	}
	if m.flow.exitNote != "" {
		b.WriteString(sWarn.Render(m.flow.exitNote) + "\n")
	}
	b.WriteString("\n" + wrapParts([]string{sHelpBar.Render("[Enter] connect"), sHelpBar.Render("[c] check again"), sHelpBar.Render("[s] start again"), sHelpBar.Render("[a] new address"), sHelpBar.Render("[r] remove"), sHelpBar.Render("[n] new exit"), sHelpBar.Render("[Esc] close")}, w-6))
	return boxStyle(colorCyan, w).Render(b.String())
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

// exitNotes says what websites see through an exit, which is easily expected
// to be more than it is.
func exitNotes(k knownExit) []string {
	var notes []string
	host := k.Target[strings.LastIndex(k.Target, "@")+1:]
	if ip, err := netip.ParseAddr(host); err == nil && (ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
		notes = append(notes, k.Name+" is on your own network: websites see the same public address as without it, unless it has another way out, such as InviZible.")
	}
	if !k.Kernel {
		notes = append(notes, "Websites see the TCP fingerprint of "+k.Name+", not your persona.")
	}
	return notes
}

// routeArgs adds what the connection runs through and how WireGuard travels.
func (m tunnelModel) routeArgs(args []string) []string {
	if m.via != "" {
		args = append(args, "--through", m.via)
	}
	if w := wrapChoices[m.wrap]; w != "" {
		args = append(args, "--wrap", w)
	}
	return args
}
