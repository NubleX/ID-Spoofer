package main

import (
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/netident"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/takeover"
	tea "github.com/charmbracelet/bubbletea"
)

// statusModel displays the current system fingerprint and spoofing state.
type statusModel struct {
	others  []takeover.Finding // what else controls the identity
	scanned bool
	page    string // read in the background: it runs a dozen programs
	looping bool
}

type (
	statusPage string
	statusTick struct{}
)

func statusTickCmd() tea.Cmd {
	return tea.Tick(5*time.Second, func(time.Time) tea.Msg { return statusTick{} })
}

func readStatus() tea.Msg { return statusPage(buildStatus(100)) }

// takeoverMsg asks for the terminal to switch the others off, or back on.
type takeoverMsg struct{ undo bool }

func newStatusModel() statusModel {
	return statusModel{}
}

func (m statusModel) Update(msg tea.Msg) (statusModel, tea.Cmd) {
	if k, ok := msg.(tea.KeyMsg); ok && runtime.GOOS == "linux" {
		switch k.String() {
		case "t":
			return m, func() tea.Msg { return takeoverMsg{} }
		case "z":
			return m, func() tea.Msg { return takeoverMsg{undo: true} }
		}
	}
	return m, nil
}

func (m statusModel) View(width int) string {
	if m.page == "" {
		return m.othersPanel(width) + "\n" + sTableDim.Render("  reading the system...")
	}
	return m.othersPanel(width) + "\n" + m.page
}

// buildStatus describes the system as it is now.
func buildStatus(width int) string {
	var b strings.Builder

	// ── Hostname ──
	b.WriteString(sPanelTitle.Render("  SYSTEM IDENTITY") + "\n")
	b.WriteString(sSeparator.Render("  "+strings.Repeat("\u2500", min(width-4, 76))) + "\n\n")

	name := reportHostname()
	by := "the machine's own name"
	if name.Original != "" {
		by = "set for this start, really " + name.Original
	}
	b.WriteString(columns("  %-22s %s  %s\n",
		sTableHeader.Render("Hostname"),
		sTableRow.Render(name.Current),
		sTableDim.Render("["+by+"]")))

	// ── Persona state ──
	personaType := "none"
	if pt, ok := stateM.Get("PERSONA_TYPE"); ok && pt != "" {
		personaType = pt
	}
	b.WriteString(columns("  %-22s %s\n",
		sTableHeader.Render("Active Persona"),
		sSpoofed.Render(personaType)))

	b.WriteString("\n")

	// ── Network Interfaces + MACs ──
	b.WriteString(sPanelTitle.Render("  INTERFACES") + "\n")
	b.WriteString(sSeparator.Render("  "+strings.Repeat("\u2500", min(width-4, 76))) + "\n")

	origMACs, _ := stateM.Get("ORIG_MACS")
	origMap := parseMACState(origMACs)
	macs := currentMACMap()
	for _, name := range slices.Sorted(maps.Keys(macs)) {
		mac := macs[name]
		orig := origMap[name]
		tag := sTableDim.Render("[original]")
		if orig != "" && !strings.EqualFold(orig, mac) {
			tag = sSpoofed.Render("[spoofed]")
		}
		b.WriteString(columns("  %-14s %-20s %s\n",
			sTableRow.Render(name), sTableRow.Render(mac), tag))
	}
	b.WriteString("\n")

	// ── TCP/IP Fingerprint ──
	b.WriteString(sPanelTitle.Render("  TCP/IP FINGERPRINT") + "\n")
	b.WriteString(sSeparator.Render("  "+strings.Repeat("\u2500", min(width-4, 76))) + "\n")

	type fpRow struct {
		label string
		key   string
		hint  string
	}
	rows := []fpRow{
		{"TTL", "net.ipv4.ip_default_ttl", "128=Windows, 64=Linux/macOS"},
		{"tcp_timestamps", "net.ipv4.tcp_timestamps", "0=Windows, 1=Linux/macOS"},
		{"tcp_window_scaling", "net.ipv4.tcp_window_scaling", ""},
		{"tcp_sack", "net.ipv4.tcp_sack", ""},
		{"tcp_ecn", "net.ipv4.tcp_ecn", "0=off, 1=on, 2=passive"},
	}

	origKeys := map[string]string{
		"net.ipv4.ip_default_ttl":     "ORIG_TTL",
		"net.ipv4.tcp_timestamps":     "ORIG_TCP_TIMESTAMPS",
		"net.ipv4.tcp_window_scaling": "ORIG_TCP_WINDOW_SCALING",
		"net.ipv4.tcp_sack":           "ORIG_TCP_SACK",
		"net.ipv4.tcp_ecn":            "ORIG_TCP_ECN",
	}

	for _, r := range rows {
		val := runCmd("sysctl", "-n", r.key)
		tag := ""
		if sk, ok := origKeys[r.key]; ok {
			if orig, found := stateM.Get(sk); found && orig != "" && orig != val {
				tag = sSpoofed.Render(" [modified]")
			}
		}
		hint := ""
		if r.hint != "" {
			hint = sTableDim.Render("  (" + r.hint + ")")
		}
		b.WriteString(columns("  %-22s %s%s%s\n",
			sTableHeader.Render(r.label), sTableRow.Render(val), tag, hint))
	}
	b.WriteString("\n")

	// ── iptables ──
	b.WriteString(sPanelTitle.Render("  IPTABLES") + "\n")
	b.WriteString(sSeparator.Render("  "+strings.Repeat("\u2500", min(width-4, 76))) + "\n")

	iptOut := runCmd("iptables", "-t", "mangle", "-S", "IDSPOOF_NETEMU")
	if strings.Contains(iptOut, "IDSPOOF_NETEMU") {
		b.WriteString(sOK.Render("  IDSPOOF_NETEMU chain active") + "\n")
		for _, line := range strings.Split(iptOut, "\n") {
			if line != "" {
				b.WriteString(sTableDim.Render("    "+line) + "\n")
			}
		}
	} else {
		// Check old chain name for backward compat.
		iptOutOld := runCmd("iptables", "-t", "mangle", "-S", "IDSPOOF_WINEMU")
		if strings.Contains(iptOutOld, "IDSPOOF_WINEMU") {
			b.WriteString(sWarn.Render("  IDSPOOF_WINEMU chain (legacy) active") + "\n")
		} else {
			b.WriteString(sTableDim.Render("  No ID-Spoofer iptables rules") + "\n")
		}
	}

	// ── NFQUEUE ──
	pid, persona, alive := netident.RewriterStatus(stateM.Dir())
	switch {
	case alive:
		b.WriteString(sOK.Render(fmt.Sprintf("  Rewriter active — PID %d, persona %s (queue 42)", pid, persona)) + "\n")
	case strings.Contains(iptOut, "NFQUEUE"):
		b.WriteString(sWarn.Render("  STALE — rule present, no live rewriter: new TCP connections time out") + "\n")
		b.WriteString(sTableDim.Render("  fix: idspoof apply --netident  |  idspoof restore --netident") + "\n")
	default:
		b.WriteString(sTableDim.Render("  NFQUEUE not active") + "\n")
	}

	// ── Tunnel ──
	b.WriteString("\n")
	b.WriteString(sPanelTitle.Render("  TUNNEL") + "\n")
	b.WriteString(sSeparator.Render("  "+strings.Repeat("\u2500", min(width-4, 76))) + "\n")

	if st := orch.TunnelStatus(); st.Running {
		b.WriteString(fmt.Sprintf("  %s  mode: %s  %s\n",
			sSpoofed.Render(st.Protocol),
			sTableRow.Render(string(st.Mode)), sTableDim.Render(st.Details)))
	} else {
		b.WriteString(sTableDim.Render("  No active tunnel") + "\n")
	}

	// ── State version ──
	if v, ok := stateM.Get("STATE_VERSION"); ok {
		b.WriteString(fmt.Sprintf("\n  %s %s\n",
			sTableDim.Render("State version:"), sTableRow.Render(v)))
	}

	return b.String()
}

// othersPanel lists what competes with ID-Spoofer on this machine.
func (m statusModel) othersPanel(width int) string {
	if runtime.GOOS != "linux" {
		return ""
	}
	var b strings.Builder
	b.WriteString(sPanelTitle.Render("  WHO ELSE SETS YOUR IDENTITY") + "\n")
	b.WriteString(sSeparator.Render("  "+strings.Repeat("\u2500", min(width-4, 76))) + "\n")
	active := takeover.Active(m.others)
	switch {
	case !m.scanned:
		b.WriteString(sTableDim.Render("  looking...") + "\n")
	case len(m.others) == 0:
		b.WriteString(sOK.Render("  nobody") + "\n")
	default:
		for _, f := range active {
			b.WriteString(fmt.Sprintf("  %s %s  %s\n", sWarn.Render("!"), sTableRow.Render(f.Name), sTableDim.Render(strings.Join(f.Controls, ", "))))
		}
		if n := len(m.others) - len(active); n > 0 {
			b.WriteString(sTableDim.Render(fmt.Sprintf("  %d more installed, but switched off", n)) + "\n")
		}
	}
	b.WriteString(sTableDim.Render("  [t] take over, with backup   [z] undo the takeover") + "\n")
	return b.String()
}
