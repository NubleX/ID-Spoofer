package main

import (
	"fmt"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/tunnel"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/vpn"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/boot"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/profile"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/spoofer"
)

func key(s string) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)} }

func testTUI(t *testing.T) mainModel {
	t.Helper()
	old, oldBoot := cfg, bootConfigPath
	t.Cleanup(func() { cfg, bootConfigPath = old, oldBoot })
	cfg.StateDir = t.TempDir()
	bootConfigPath = filepath.Join(cfg.StateDir, "boot.yaml")
	m := newMainModel()
	m.activeTab = tabTunnel
	return m
}

func press(t *testing.T, m mainModel, keys ...string) (mainModel, tea.Cmd) {
	t.Helper()
	var cmd tea.Cmd
	for _, k := range keys {
		var next tea.Model
		next, cmd = m.Update(key(k))
		m = next.(mainModel)
	}
	return m, cmd
}

func TestTunnelOptionsReachTheStart(t *testing.T) {
	m := testTUI(t)
	m, _ = press(t, m, "j", "s", "w", "w", "w") // Tor, kill switch, both networks
	opts, _, msg := m.withTunnel(spoofer.Options{}, "tor")
	if msg != "" || !opts.TunnelKill || !opts.TunnelTrial || !slices.Equal(opts.TunnelWith, []string{"tor", "i2p"}) {
		t.Fatalf("got %+v %q", opts, msg)
	}
	// Proxy mode has neither.
	m, _ = press(t, m, "m")
	opts, _, _ = m.withTunnel(spoofer.Options{}, "tor")
	if opts.TunnelMode != "socks" || opts.TunnelKill || opts.TunnelWith != nil {
		t.Fatalf("proxy mode got %+v", opts)
	}
	if a := strings.Join(m.tunnel.autoArgs(), " "); a != "vpn up auto --mode proxy" {
		t.Errorf("auto: %s", a)
	}
	m, _ = press(t, m, "m")
	if a := strings.Join(m.tunnel.autoArgs(), " "); a != "vpn up auto --mode full --with tor,i2p --kill-switch" {
		t.Errorf("auto: %s", a)
	}
}

// The kill switch is asked about even when the revert guard is off.
func TestKillSwitchIsAlwaysAskedAbout(t *testing.T) {
	m := testTUI(t)
	for i := range m.identity.items {
		if m.identity.items[i].opKey == "guard" {
			m.identity.items[i].checked = false
		}
	}
	done := opDoneMsg{title: "Apply", opts: spoofer.Options{Tunnel: "tor", TunnelKill: true, TunnelTrial: true},
		results: []spoofer.Result{{Operation: spoofer.OpTunnel, Success: true}}}
	next, _ := m.Update(done)
	m = next.(mainModel)
	if m.flow.kind != ovGuard || time.Until(m.flow.deadline) > (guardSeconds-4)*time.Second {
		t.Fatalf("overlay %d, %s left", m.flow.kind, time.Until(m.flow.deadline))
	}
	if _, cmd := press(t, m, "y"); cmd == nil {
		t.Error("keeping the changes does not confirm the kill switch")
	}
}

func TestDeployForm(t *testing.T) {
	m := testTUI(t).openDeploy()
	for i := range m.flow.inputs {
		if m.flow.inputs[i].placeholder == "" {
			t.Errorf("field %s has no hint", m.flow.labels[i])
		}
	}
	if !strings.Contains(m.viewOverlay(100), "user@host") {
		t.Error("the form does not say what to enter")
	}
	args, err := deployArgs("vps", map[string]string{"target": "me@exit.example", "ssh": "8022", "kernel": "yes"})
	if want := "exit deploy --name=vps --ssh-port=8022 --kernel -- me@exit.example"; err != nil || strings.Join(args, " ") != want {
		t.Errorf("got %v %v", args, err)
	}
	for _, bad := range []map[string]string{{}, {"target": "-oProxyCommand=id"}, {"target": "h", "port": "0"}, {"target": "h", "kernel": "maybe"}, {"target": "h", "binary": "/does/not/exist"}} {
		if _, err := deployArgs("", bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if _, err := deployArgs("../x", map[string]string{"target": "h"}); err == nil {
		t.Error("accepted a path as the name")
	}
}

func TestBootOverlayKeepsHostname(t *testing.T) {
	m := testTUI(t)
	if err := boot.Save(bootConfigPath, boot.Config{Hostname: true, MAC: true}); err != nil {
		t.Fatal(err)
	}
	m = m.openBoot()
	if !m.flow.bootProp.Hostname {
		t.Error("the selection drops the host name")
	}
	m, _ = press(t, m, "h")
	if m.flow.bootProp.Hostname {
		t.Error("H does not toggle the host name")
	}
}

func TestFailoverNeedsAProfile(t *testing.T) {
	m := testTUI(t)
	if m, cmd := press(t, m, "f"); cmd != nil || m.tunnel.noteOK {
		t.Error("failover started without a profile")
	}
	if _, err := m.tunnel.store.Save(profile.Profile{Name: "a", Tunnel: "ssh"}, "host: exit.example\nuser: me\n"); err != nil {
		t.Fatal(err)
	}
	m.tunnel.reload()
	if _, cmd := press(t, m, "f"); cmd == nil {
		t.Error("failover does not start")
	}
}

// The tabs and keys stay on the screen, and the rest can be reached.
func TestLongPagesScroll(t *testing.T) {
	m := testTUI(t)
	m.width, m.height = 100, 24
	m.activeTab = tabStatus
	m.status.scanned = true
	var b strings.Builder
	for i := range 60 {
		fmt.Fprintf(&b, "row %d\n", i)
	}
	m.status.page = b.String()
	if v := m.View(); lipgloss.Height(v) > 24 || !strings.Contains(v, "Quit") || !strings.Contains(v, "Status") || strings.Contains(v, "row 59") {
		t.Fatalf("%d lines:\n%s", lipgloss.Height(v), v)
	}
	first := m.View()
	m, _ = press(t, m, "j")
	if m.View() == first {
		t.Error("j does not scroll")
	}
	m, _ = press(t, m, "k")
	if m.View() != first {
		t.Error("k does not scroll back")
	}
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	if next.(mainModel).View() == first {
		t.Error("the arrow does not scroll")
	}
	m, _ = press(t, m, "G")
	if !strings.Contains(m.View(), "row 59") {
		t.Error("the end cannot be reached")
	}
	m, _ = press(t, m, "j", "j", "j", "g")
	if m.View() != first {
		t.Error("g does not go to the top")
	}
}

func TestColumnsIgnoreColours(t *testing.T) {
	got := columns("%-6s|%6s|%-2s|", "\x1b[31mab\x1b[0m", "\x1b[1mcd\x1b[0m", "long")
	if plain := ansi.Strip(got); plain != "ab    |    cd|long|" {
		t.Errorf("%q", plain)
	}
}

// Seen on a real machine: Shift was stuck, and nothing in the TUI moved.
func TestMovementWorksWithShift(t *testing.T) {
	m := testTUI(t)
	m.width, m.height = 100, 24
	m.activeTab, m.status.scanned = tabStatus, true
	m.status.page = strings.Repeat("row\n", 60)
	for _, step := range []struct {
		key  tea.KeyMsg
		want int
	}{
		{tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("J")}, 1},
		{tea.KeyMsg{Type: tea.KeyShiftDown}, 2},
		{tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("K")}, 1},
		{tea.KeyMsg{Type: tea.KeyShiftUp}, 0},
	} {
		next, _ := m.Update(step.key)
		if m = next.(mainModel); m.scroll != step.want {
			t.Fatalf("%s: line %d, want %d", step.key, m.scroll, step.want)
		}
	}
	m = m.openDeploy()
	if m, _ = press(t, m, "J", "K"); !strings.Contains(m.viewOverlay(100), "JK") {
		t.Error("capitals cannot be typed into a form")
	}
}

func TestThroughAndWrapReachTheStart(t *testing.T) {
	m := testTUI(t)
	m.tunnel.profiles = []profile.Profile{{Name: "phone", Tunnel: "wireguard", ConfigPath: "/x/phone.conf"}, {Name: "server", Tunnel: "wireguard", ConfigPath: "/x/server.conf"}}
	m.tunnel.picked = map[string]string{"wireguard": "server"}
	m.activeTab = tabTunnel
	for i, it := range m.tunnel.items {
		if it.opKey == "tunnel-wireguard" {
			m.tunnel.cursor = i
		}
	}
	m, _ = press(t, m, "v")
	if m.tunnel.via != "tor" {
		t.Fatalf("v: %q", m.tunnel.via)
	}
	m, _ = press(t, m, "v", "c", "c")
	if m.tunnel.via != "phone" || wrapChoices[m.tunnel.wrap] != "quic" {
		t.Fatalf("via %q, wrap %q", m.tunnel.via, wrapChoices[m.tunnel.wrap])
	}
	if v := m.tunnel.View(110); !strings.Contains(v, "through: phone") || !strings.Contains(v, "inside QUIC") {
		t.Errorf("not shown:\n%s", v)
	}
	opts, _, _ := m.withTunnel(spoofer.Options{}, "wireguard")
	if len(opts.TunnelThrough) != 1 || opts.TunnelThrough[0].Config != "/x/phone.conf" || opts.TunnelWrap != "quic" {
		t.Errorf("%+v", opts)
	}
	if a := strings.Join(m.tunnel.upArgs("server"), " "); !strings.Contains(a, "--through phone --wrap quic") {
		t.Errorf("%s", a)
	}
	m, _ = press(t, m, "v")
	if m.tunnel.via != "" {
		t.Errorf("the server itself is offered: %q", m.tunnel.via)
	}
}

func TestLogWindowFollowsAndScrolls(t *testing.T) {
	m := testTUI(t)
	m.width, m.height = 100, 20
	var b strings.Builder
	for i := range 80 {
		fmt.Fprintf(&b, "2026-12-09 06:00:%02d line %d\n", i%60, i)
	}
	if err := os.WriteFile(vpn.LogPath(cfg.StateDir), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	tunnel.StateDir = cfg.StateDir
	m, _ = press(t, m, "V")
	if m.flow.kind != ovLog || !strings.Contains(m.View(), "line 79") || !strings.Contains(m.View(), "following") {
		t.Fatalf("not at the end:\n%s", m.View())
	}
	m, _ = press(t, m, "k", "k", "k")
	if m.flow.follow || strings.Contains(m.View(), "line 79") {
		t.Error("scrolling back still follows")
	}
	m, _ = press(t, m, "G")
	if !m.flow.follow || !strings.Contains(m.View(), "line 79") {
		t.Error("G does not follow again")
	}
	os.WriteFile(vpn.LogPath(cfg.StateDir), []byte(b.String()+"2026-12-09 06:01:00 connected: new\n"), 0o600)
	next, _ := m.Update(logTickMsg{})
	if m = next.(mainModel); !strings.Contains(m.View(), "connected: new") {
		t.Error("new lines do not appear")
	}
	if m, _ = press(t, m, "esc"); m.flow.kind != ovNone {
		t.Error("esc does not close it")
	}
}
