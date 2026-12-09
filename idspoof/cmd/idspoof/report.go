package main

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/config"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/netident"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/takeover"
)

// report is what `idspoof status --json` prints. It never holds keys,
// passwords or config contents, so it is safe to paste into a bug report
// apart from the addresses it exists to show.
type report struct {
	Version    string             `json:"version"`
	Time       time.Time          `json:"time"`
	OS         string             `json:"os"`
	Hostname   hostnameReport     `json:"hostname"`
	Interfaces []interfaceReport  `json:"interfaces"`
	Persona    string             `json:"persona,omitempty"`
	Tunnel     tunnelReport       `json:"tunnel"`
	Queue      queueReport        `json:"packet_queue"`
	Rules      []string           `json:"firewall_rules"`
	Modules    []string           `json:"kernel_modules,omitempty"`
	Competing  []takeover.Finding `json:"competing"`
}

type hostnameReport struct {
	Current  string `json:"current"`
	Original string `json:"original,omitempty"`
	SetBy    string `json:"set_by"`
}

type interfaceReport struct {
	Name     string `json:"name"`
	MAC      string `json:"mac"`
	Hardware string `json:"hardware_mac,omitempty"`
	SetBy    string `json:"set_by"`
}

type tunnelReport struct {
	Running  bool   `json:"running"`
	Protocol string `json:"protocol,omitempty"`
	Mode     string `json:"mode,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
}

type queueReport struct {
	Number  int    `json:"number,omitempty"`
	PID     int    `json:"pid,omitempty"`
	Persona string `json:"persona,omitempty"`
	State   string `json:"state"` // off, active, or stale: a rule nobody serves
}

// reportHostname tells the host name and who set it.
func reportHostname() hostnameReport {
	host, _ := os.Hostname()
	orig, spoofed := stateM.Get("ORIG_HOSTNAME")
	if set, ok := stateM.Get("SPOOFED_HOSTNAME"); ok && set == host && spoofed {
		return hostnameReport{Current: host, Original: orig, SetBy: "idspoof"}
	}
	return hostnameReport{Current: host, SetBy: "system"}
}

func buildReport() report {
	r := report{Version: config.Version, Time: time.Now().UTC(), OS: runtime.GOOS, Rules: []string{}, Competing: competitors()}
	if r.Competing == nil {
		r.Competing = []takeover.Finding{}
	}
	r.Persona, _ = stateM.Get("PERSONA_TYPE")

	r.Hostname = reportHostname()

	st := orch.TunnelStatus()
	r.Tunnel = tunnelReport{Running: st.Running}
	if st.Running {
		r.Tunnel.Protocol, r.Tunnel.Mode, r.Tunnel.Endpoint = st.Protocol, string(st.Mode), st.Endpoint
	}

	r.Rules = append(r.Rules, ownedRules()...)
	pid, persona, alive := netident.RewriterStatus(stateM.Dir())
	r.Queue.State = "off"
	queued := strings.Contains(strings.Join(r.Rules, "\n"), "NFQUEUE")
	switch {
	case alive:
		r.Queue = queueReport{Number: 42, PID: pid, Persona: persona, State: "active"}
	case queued:
		r.Queue = queueReport{Number: 42, State: "stale"}
	}
	r.Modules = loadedModules("xt_NFQUEUE", "nfnetlink_queue", "xt_TCPMSS", "xt_HL", "tun", "wireguard")

	spoofedMACs, _ := stateM.Get("SPOOFED_MACS")
	r.Interfaces = interfaceReports(parseMACState(spoofedMACs), r.Competing)
	return r
}

// ownedRules lists the firewall rules ID-Spoofer installed, in their own
// tool's syntax.
func ownedRules() []string {
	var out []string
	if runtime.GOOS != "linux" {
		return out
	}
	for _, table := range []string{"mangle", "nat"} {
		for _, l := range strings.Split(runCmd("iptables", "-t", table, "-S"), "\n") {
			if strings.Contains(l, "IDSPOOF_") {
				out = append(out, "iptables -t "+table+" "+l)
			}
		}
	}
	for _, l := range strings.Split(runCmd("nft", "list", "tables"), "\n") {
		if strings.Contains(l, " idspoof") {
			out = append(out, "nft "+l)
		}
	}
	return out
}

func loadedModules(want ...string) []string {
	f, err := os.Open("/proc/modules")
	if err != nil {
		return nil
	}
	defer f.Close()
	loaded := map[string]bool{}
	for sc := bufio.NewScanner(f); sc.Scan(); {
		name, _, _ := strings.Cut(sc.Text(), " ")
		loaded[name] = true
	}
	var out []string
	for _, w := range want {
		if loaded[w] {
			out = append(out, w)
		}
	}
	return out
}

func interfaceReports(spoofed map[string]string, comp []takeover.Finding) []interfaceReport {
	hw := hardwareMACs()
	ifs, err := net.Interfaces()
	if err != nil {
		return []interfaceReport{}
	}
	out := []interfaceReport{}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || len(i.HardwareAddr) != 6 {
			continue
		}
		mac := i.HardwareAddr.String()
		rep := interfaceReport{Name: i.Name, MAC: mac, Hardware: hw[i.Name]}
		rep.SetBy = macOwner(i.Name, mac, rep.Hardware, spoofed[i.Name], comp, nmSetting, macPolicy())
		out = append(out, rep)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Name < out[b].Name })
	return out
}

// macOwner names the component that chose the current address. nm returns the
// saved network in use on an interface and its cloned-mac-address setting,
// policy says whether our own NetworkManager setting is in place.
func macOwner(name, mac, hardware, spoofed string, comp []takeover.Finding, nm func(string) (string, string), policy bool) string {
	switch {
	case spoofed != "" && strings.EqualFold(spoofed, mac):
		return "idspoof"
	case hardware != "" && strings.EqualFold(hardware, mac):
		return "hardware"
	}
	if con, val := nm(name); val != "" {
		return "NetworkManager (network " + con + ": " + val + ")"
	}
	if policy {
		return "idspoof"
	}
	for _, f := range takeover.Active(comp) {
		for _, c := range f.Controls {
			if c == takeover.MAC && f.Kind == takeover.KindService {
				return f.Name
			}
		}
	}
	if hardware == "" {
		return "unknown (no hardware address reported)"
	}
	return "unknown"
}

// hardwareMACs returns the burned-in addresses. `ip` prints permaddr only when
// it differs from the current one.
func hardwareMACs() map[string]string {
	out := map[string]string{}
	if runtime.GOOS != "linux" {
		return out
	}
	raw, err := exec.Command("ip", "-j", "-d", "link", "show").Output()
	if err != nil {
		return out
	}
	var links []struct {
		Ifname   string `json:"ifname"`
		Address  string `json:"address"`
		Permaddr string `json:"permaddr"`
		Linkinfo struct {
			Kind string `json:"info_kind"`
		} `json:"linkinfo"`
	}
	if json.Unmarshal(raw, &links) != nil {
		return out
	}
	for _, l := range links {
		switch {
		case l.Permaddr != "":
			out[l.Ifname] = l.Permaddr
		case l.Linkinfo.Kind == "":
			out[l.Ifname] = l.Address
		}
	}
	return out
}

// macPolicy reports whether NetworkManager follows ID-Spoofer's setting.
var macPolicy = func() bool {
	_, err := os.Stat("/run/NetworkManager/conf.d/95-idspoof-mac.conf")
	return err == nil
}

func nmSetting(iface string) (string, string) {
	if runtime.GOOS != "linux" {
		return "", ""
	}
	con := runCmd("nmcli", "-g", "GENERAL.CONNECTION", "device", "show", iface)
	if con == "" || con == "N/A" || con == "--" {
		return "", ""
	}
	for _, k := range []string{"802-11-wireless.cloned-mac-address", "802-3-ethernet.cloned-mac-address"} {
		if v := runCmd("nmcli", "-g", k, "connection", "show", con); v != "" && v != "N/A" && v != "--" {
			return con, strings.ReplaceAll(v, `\:`, ":")
		}
	}
	return "", ""
}
