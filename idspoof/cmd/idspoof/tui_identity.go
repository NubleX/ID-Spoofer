package main

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/netident"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/spoofer"
)

// checkItem represents a TUI menu item.
// Items with a non-empty group are mutually exclusive (radio behaviour).
type checkItem struct {
	label       string
	opKey       string // "mac", "sysinfo", "persona-windows", etc.
	group       string // "" = checkbox, "persona" = radio group
	descTitle   string
	description string
	checked     bool
	separator   bool
	section     string
}

var identityItems = []checkItem{
	// ── Identity ──
	{
		label: "MAC Address Spoofing", opKey: "mac",
		descTitle: "MAC Address Spoofing",
		separator: true, section: "Identity",
		description: "Randomizes the hardware (MAC) address on\nevery network interface using locally-\nadministered unicast addresses (02:xx:...).\n\nDefeats MAC-based device tracking on the\nLAN. No external tools required \u2014 uses\na direct kernel ioctl (SIOCSIFHWADDR).",
		checked:     true,
	},
	{
		label: "System Info Display", opKey: "sysinfo",
		descTitle:   "System Info Display",
		description: "Generates a randomized hardware profile:\nmanufacturer, product name, and serial\nnumber \u2014 then logs it.\n\nDisplay-only: DMI/SMBIOS tables are\nread-only in Linux without specialized\nfirmware tools.",
	},

	// ── Network Persona (radio) ──
	{
		label: "None (leave TCP/IP stack alone)", opKey: "persona-none", group: "persona",
		descTitle: "No Network Persona",
		separator: true, section: "Network Persona",
		description: "Do not change the TCP/IP fingerprint.\n\nNo sysctl writes, no iptables chain,\nno NFQUEUE rewriter, no DHCP changes.\n\nPick this to change only the MAC\naddress, the system profile or the\ntunnel.",
		checked:     true,
	},
	{
		label: "Windows 10/11", opKey: "persona-windows", group: "persona",
		descTitle:   "Windows 10/11 Persona",
		description: "Projects a Windows 10/11 TCP/IP identity\nat the wire level. Five layers activate:\n\n\u2022 sysctl: TTL=128, timestamps=0,\n  wscale=8, SACK=1, ECN=0\n\u2022 iptables IDSPOOF_NETEMU chain:\n  MSS clamped to 1460 on SYN packets\n\u2022 NFQUEUE queue 42: rewrites IP ID\n  and TCP options to Windows layout\n\u2022 DHCP: Windows hostname + vendor\n  class \"MSFT 5.0\" (Option 60)\n\u2022 mDNS: Avahi stopped\n\np0f: *:128:0:*:65535,8:mss,nop,ws,\n     nop,nop,sok:df,id+:0",
	},
	{
		label: "macOS (Sonoma+)", opKey: "persona-macos", group: "persona",
		descTitle:   "macOS Persona",
		description: "Projects a macOS Sonoma+ TCP/IP identity.\n\n\u2022 TTL=64, TCP timestamps ENABLED\n\u2022 TCP options: MSS,NOP,WScale,NOP,\n  NOP,Timestamps,SACKPermitted\n\u2022 DHCP: Mac-style hostname,\n  no vendor class\n\u2022 mDNS/Bonjour: Avahi left running\n\np0f: *:64:0:*:65535,8:mss,nop,ws,\n     nop,nop,ts,sok,eol+1:df,id+:0",
	},
	{
		label: "Linux (Ubuntu/Arch/Fedora)", opKey: "persona-linux", group: "persona",
		descTitle:   "Linux Persona",
		description: "Projects a modern Linux TCP/IP identity.\n\n\u2022 sysctl: TTL=64, timestamps=1,\n  wscale=7, SACK=1, ECN=2\n\u2022 NFQUEUE: TCP options in kernel\n  order: MSS,SACK,TS,NOP,WScale\n\u2022 DHCP: distro-style hostname\n  (ubuntu-desktop, archlinux...)\n\u2022 Avahi/mDNS: left running\n\np0f: *:64:0:*:29200,7:mss,sackOK,\n     ts,nop,ws:df,id+:0",
	},
	{
		label: "iOS 17+ (iPhone/iPad)", opKey: "persona-ios", group: "persona",
		descTitle:   "iOS Persona",
		description: "Projects an iOS 17+ fingerprint.\nNearly identical to macOS with\none key difference:\n\n\u2022 Window scale factor: 16 (vs 8)\n\nDHCP hostname uses iOS-style format\n(\"Users-iPhone\", \"Admins-iPad\").\nAll other params match macOS:\nTTL=64, timestamps, Bonjour.",
	},
	{
		label: "Android 12+ (Phone/Tablet)", opKey: "persona-android", group: "persona",
		descTitle:   "Android Persona",
		description: "Projects an Android 12+ network\nidentity at the wire level.\n\nAndroid uses the Linux kernel so\nTCP options order is identical, but\nparameters differ:\n\n\u2022 sysctl: TTL=64, timestamps=1,\n  wscale=8, ECN=0 (ROM default)\n\u2022 NFQUEUE: MSS,SACK,TS,NOP,WScale\n  (Linux kernel order)\n\u2022 DHCP: android-XXXXXXXXXXXXXXXX\n  style hostname\n\u2022 mDNS: left running\n\np0f: *:64:0:*:65535,8:mss,sackOK,\n     ts,nop,ws:df,id+:0",
	},

	// ── Safety ──
	{
		label: "Auto-revert guard (30 s)", opKey: "guard",
		descTitle: "Auto-revert Guard",
		separator: true, section: "Safety",
		description: "After a change that can affect your\nconnection (MAC, persona, tunnel), a\n30 second countdown starts.\n\nPress Y to keep the change. If you\ndo nothing, or press N, everything is\nrestored automatically.\n\nTurn this off only if you can recover\nthe network some other way.",
		checked:     true,
	},
}

// identityModel manages the identity + persona selection.
type identityModel struct {
	items  []checkItem
	cursor int
}

func newIdentityModel() identityModel {
	items := make([]checkItem, len(identityItems))
	copy(items, identityItems)
	return identityModel{items: items}
}

func (m identityModel) Update(msg tea.Msg) (identityModel, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
			}
		case "down", "j":
			if m.cursor < len(m.items)-1 {
				m.cursor++
			}
		case " ":
			it := &m.items[m.cursor]
			if it.group == "" {
				it.checked = !it.checked
			} else {
				for i := range m.items {
					if m.items[i].group == it.group {
						m.items[i].checked = false
					}
				}
				it.checked = true
			}
		}
	}
	return m, nil
}

func (m identityModel) View(width int) string {
	// Left column: items.
	var leftLines []string
	for i, it := range m.items {
		if it.separator {
			if i > 0 {
				leftLines = append(leftLines, "")
			}
			leftLines = append(leftLines, sSectionTitle.Render(it.section))
			leftLines = append(leftLines, sSeparator.Render(strings.Repeat("\u2500", 30)))
		}

		indicator, labelSt := m.renderIndicator(i, it)
		leftLines = append(leftLines, fmt.Sprintf("%s %s", indicator, labelSt.Render(it.label)))
	}

	for len(leftLines) < 18 {
		leftLines = append(leftLines, "")
	}
	left := strings.Join(leftLines, "\n")

	// Right column: description of focused item.
	focused := m.items[m.cursor]
	var rightLines []string
	rightLines = append(rightLines, sDescTitle.Render(focused.descTitle))
	rightLines = append(rightLines, sSeparator.Render(strings.Repeat("\u2500", 42)))
	rightLines = append(rightLines, "")
	for _, line := range strings.Split(focused.description, "\n") {
		rightLines = append(rightLines, sDescBody.Render(line))
	}
	right := sDescBox.Render(strings.Join(rightLines, "\n"))

	leftWidth := 36
	leftStyled := lipgloss.NewStyle().Width(leftWidth).Render(left)
	return lipgloss.JoinHorizontal(lipgloss.Top,
		leftStyled,
		lipgloss.NewStyle().PaddingLeft(2).Render(right),
	)
}

func (m identityModel) renderIndicator(i int, it checkItem) (string, lipgloss.Style) {
	var indicator string
	if it.group != "" {
		if it.checked {
			indicator = "(\u25cf)"
		} else {
			indicator = "( )"
		}
	} else {
		if it.checked {
			indicator = "[\u2713]"
		} else {
			indicator = "[ ]"
		}
	}

	labelSt := sUnchecked
	if it.checked {
		labelSt = sChecked
	}

	ind := sUnchecked.Render(indicator)
	if i == m.cursor {
		ind = sCursor.Render(indicator)
		labelSt = sCursor
	}

	return ind, labelSt
}

// guardEnabled reports whether the auto-revert guard checkbox is ticked.
func (m identityModel) guardEnabled() bool {
	for _, it := range m.items {
		if it.opKey == "guard" {
			return it.checked
		}
	}
	return false
}

// buildOpts maps checked items to spoofer.Options.
func (m identityModel) buildOpts() spoofer.Options {
	opts := spoofer.Options{Quiet: true}
	for _, it := range m.items {
		if !it.checked {
			continue
		}
		switch it.opKey {
		case "mac":
			opts.MAC = true
		case "sysinfo":
			opts.SysInfo = true
		case "persona-windows":
			opts.NetIdent = true
			opts.PersonaType = netident.PersonaWindows
		case "persona-macos":
			opts.NetIdent = true
			opts.PersonaType = netident.PersonaMacOS
		case "persona-ios":
			opts.NetIdent = true
			opts.PersonaType = netident.PersonaiOS
		case "persona-linux":
			opts.NetIdent = true
			opts.PersonaType = netident.PersonaLinux
		case "persona-android":
			opts.NetIdent = true
			opts.PersonaType = netident.PersonaAndroid
		}
	}
	return opts
}
