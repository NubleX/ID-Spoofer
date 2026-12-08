package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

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
