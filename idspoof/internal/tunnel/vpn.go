package tunnel

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/config"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/vpn"
)

// StateDir is where sessions keep their socket and log. The command line sets
// it from --state-dir.
var StateDir = config.DefaultStateDir

// vpnTunnel runs a connection type of the vpn package. The session lives in
// its own process, so Stop and Status work from any later command.
type vpnTunnel struct {
	proto string
	title string
	bins  []string // external program, any of these; none means built in
}

func (t *vpnTunnel) Name() string { return t.title }

func (t *vpnTunnel) Available() bool {
	if len(t.bins) == 0 {
		return true
	}
	for _, b := range t.bins {
		if _, err := exec.LookPath(b); err == nil {
			return true
		}
	}
	return false
}

func (t *vpnTunnel) Start(mode Mode, cfg map[string]string) error {
	p := vpn.Profile{Name: t.proto, Tunnel: t.proto}
	if path := cfg["config"]; path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		p.Body = string(b)
	}
	if n := cfg["name"]; n != "" {
		p.Name = n
	}
	if err := vpn.Check(p.Tunnel, p.Body); err != nil {
		return err
	}
	job := vpn.Job{Profiles: []vpn.Profile{p}, Mode: vpn.ModeFull}
	if mode == ModeSocks {
		job.Mode = vpn.ModeProxy
	} else {
		job.Persona = cfg["persona"]
		job.Kill = cfg["kill"] != ""
		job.Confirmed = cfg["kill"] == "yes"
		if w := cfg["with"]; w != "" {
			job.With = strings.Split(w, ",")
		}
	}
	_, err := vpn.Start(StateDir, job)
	return err
}

func (t *vpnTunnel) Stop() error {
	_, err := vpn.Stop(StateDir)
	return err
}

func (t *vpnTunnel) Status() Status {
	if s := Session(); s.Protocol == t.proto {
		return s
	}
	return Status{Protocol: t.proto}
}

// Session is the running VPN session, whatever type it uses at the moment:
// with several profiles it changes when one fails.
func Session() Status {
	st, ok := vpn.Current(StateDir)
	if !ok || Registry[st.Tunnel] == nil {
		return Status{}
	}
	s := Status{Running: true, Protocol: st.Tunnel, Mode: ModeTransparent, Endpoint: "all traffic",
		Details: fmt.Sprintf("%s: %s", st.Profile, st.State)}
	if st.Mode == vpn.ModeProxy {
		s.Mode, s.Endpoint = ModeSocks, "socks5://"+st.Listen
	}
	if st.Kill != "" {
		s.Details += ", kill switch " + st.Kill
	}
	if len(st.With) > 0 {
		s.Details += ", next to it " + strings.Join(st.With, " and ")
	}
	return s
}

// Retired names tunnels that older versions offered but that could never
// work, with the reason.
var Retired = map[string]string{
	"vpn-over-tor": "VPN over Tor was removed: WireGuard needs UDP and Tor carries only TCP. Use tor-over-vpn instead.",
	"lwo":          "LWO was removed: it needs a modified WireGuard server that only Mullvad runs. Use wireguard, or ssh where UDP is blocked.",
}
