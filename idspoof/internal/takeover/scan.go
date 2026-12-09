// Package takeover finds everything on a Linux system that also sets the MAC
// address, hostname or TCP fingerprint, and can switch it off so ID-Spoofer is
// the only owner. Every change is recorded first and can be undone.
//
// All paths are resolved below System.Root and all commands go through
// System.Run, so tests work on a temporary tree.
package takeover

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// What a component controls.
const (
	MAC      = "mac"
	Hostname = "hostname"
	TCP      = "tcp"
)

// Kinds of component.
const (
	KindService = "service"
	KindSysctl  = "sysctl"
	KindBinary  = "binary"
	KindProfile = "network-profile"
	KindDropin  = "networkmanager-config"
	KindHook    = "package-hook"
	KindPackage = "package"
)

// Finding is one component that competes with ID-Spoofer.
type Finding struct {
	Kind     string   `json:"kind"`
	Name     string   `json:"name"`
	Path     string   `json:"path"`
	Controls []string `json:"controls"`
	Detail   string   `json:"detail"`
	// Active is false when the component is present but currently switched
	// off, so it only matters if an update or a person turns it on.
	Active bool `json:"active"`
}

// System is the machine being inspected.
type System struct {
	Root string
	Run  func(name string, args ...string) (string, error)
}

// Host returns the running system.
func Host() System {
	return System{Root: "/", Run: func(name string, args ...string) (string, error) {
		out, err := exec.Command(name, args...).Output()
		return strings.TrimSpace(string(out)), err
	}}
}

func (s System) path(p string) string { return filepath.Join(s.Root, p) }

func (s System) read(p string) (string, bool) {
	b, err := os.ReadFile(s.path(p))
	return string(b), err == nil
}

func (s System) exists(p string) bool {
	_, err := os.Lstat(s.path(p))
	return err == nil
}

func (s System) glob(pattern string) []string {
	m, _ := filepath.Glob(s.path(pattern))
	for i := range m {
		rel, _ := filepath.Rel(s.Root, m[i])
		m[i] = "/" + rel
	}
	sort.Strings(m)
	return m
}

// Directories and names that are fixed across the package.
const (
	unitDir     = "/etc/systemd/system"
	profileDir  = "/etc/NetworkManager/system-connections"
	macHookConf = "/etc/default/macchanger"
	ownDropin   = "/etc/NetworkManager/conf.d/90-idspoof-persona.conf"
)

var (
	macCmdRe  = regexp.MustCompile(`macchanger|hardware-spoof|ip\s+link\s+set\s+.*\baddress\b|ifconfig\s+.*\bhw\s+ether\b`)
	hostCmdRe = regexp.MustCompile(`hostnamectl\s+(set-hostname|hostname)\s+\S|hardware-spoof`)
	assignRe  = regexp.MustCompile(`^\s*-?([\w./-]+)\s*=\s*(.*?)\s*$`)

	// Programs older ID-Spoofer versions installed outside a package.
	legacyBins = []string{"hardware-spoof.sh", "advanced-hardware-spoof.sh", "spoof-menu.sh", "idspoof-menu.sh"}

	// The sysctls a persona sets, with the kernel's own defaults.
	tcpKeys = map[string]string{
		"net.ipv4.ip_default_ttl":     "64",
		"net.ipv4.tcp_timestamps":     "1",
		"net.ipv4.tcp_window_scaling": "1",
		"net.ipv4.tcp_sack":           "1",
		"net.ipv4.tcp_ecn":            "2",
	}

	// Settings in a saved network that override ID-Spoofer's, by section.
	profileKeys = map[string]map[string]string{
		"wifi":     {"cloned-mac-address": MAC, "mac-address-randomization": MAC},
		"ethernet": {"cloned-mac-address": MAC},
		"ipv4":     {"dhcp-hostname": Hostname, "dhcp-send-hostname": Hostname, "dhcp-vendor-class-identifier": Hostname},
		"ipv6":     {"dhcp-hostname": Hostname, "dhcp-send-hostname": Hostname},
	}
)

// Scan lists every competing component. It changes nothing.
func (s System) Scan() []Finding {
	var out []Finding
	out = append(out, s.scanServices()...)
	out = append(out, s.scanSysctl()...)
	out = append(out, s.scanBinaries()...)
	out = append(out, s.scanProfiles()...)
	out = append(out, s.scanDropins()...)
	out = append(out, s.scanMacchanger()...)
	return out
}

// Active returns only the findings that act today.
func Active(all []Finding) []Finding {
	var out []Finding
	for _, f := range all {
		if f.Active {
			out = append(out, f)
		}
	}
	return out
}

func (s System) unitEnabled(name string) bool {
	return len(s.glob(unitDir+"/*.wants/"+name)) > 0 || len(s.glob(unitDir+"/*.requires/"+name)) > 0
}

func (s System) scanServices() []Finding {
	var out []Finding
	for _, p := range s.glob(unitDir + "/*.service") {
		name := filepath.Base(p)
		if name == "idspoof.service" || name == "idspoof-exit.service" {
			continue
		}
		// A symlink points at a packaged unit; those are not leftovers.
		if fi, err := os.Lstat(s.path(p)); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		body, ok := s.read(p)
		if !ok {
			continue
		}
		var controls []string
		var cmd string
		for _, l := range strings.Split(body, "\n") {
			l = strings.TrimSpace(l)
			if !strings.HasPrefix(l, "Exec") {
				continue
			}
			m, h := macCmdRe.MatchString(l), hostCmdRe.MatchString(l)
			if m && !has(controls, MAC) {
				controls = append(controls, MAC)
			}
			if h && !has(controls, Hostname) {
				controls = append(controls, Hostname)
			}
			if (m || h) && cmd == "" {
				cmd = l
			}
		}
		if len(controls) == 0 {
			continue
		}
		on := s.unitEnabled(name)
		detail := "runs at boot: " + clip(cmd, 90)
		if !on {
			detail = "installed but not enabled: " + clip(cmd, 80)
		}
		out = append(out, Finding{KindService, name, p, controls, detail, on})
	}
	return out
}

func (s System) sysctlFiles() []string {
	files := s.glob("/etc/sysctl.d/*.conf")
	if s.exists("/etc/sysctl.conf") {
		// Usually also linked from sysctl.d; list it once.
		for _, f := range files {
			if t, err := filepath.EvalSymlinks(s.path(f)); err == nil && t == s.path("/etc/sysctl.conf") {
				return files
			}
		}
		files = append(files, "/etc/sysctl.conf")
	}
	return files
}

// sysctlKey normalises net/ipv4/x to net.ipv4.x.
func sysctlKey(k string) string {
	if strings.Contains(k, "/") && !strings.Contains(k, ".") {
		return strings.ReplaceAll(k, "/", ".")
	}
	return k
}

// sysctlLine returns the key and value if the line sets a persona sysctl.
func sysctlLine(l string) (string, string, bool) {
	if i := strings.IndexAny(l, "#;"); i >= 0 {
		l = l[:i]
	}
	m := assignRe.FindStringSubmatch(l)
	if m == nil {
		return "", "", false
	}
	k := sysctlKey(m[1])
	_, ok := tcpKeys[k]
	return k, m[2], ok
}

func (s System) scanSysctl() []Finding {
	var out []Finding
	for _, p := range s.sysctlFiles() {
		body, ok := s.read(p)
		if !ok {
			continue
		}
		var set []string
		for _, l := range strings.Split(body, "\n") {
			if k, v, hit := sysctlLine(l); hit {
				set = append(set, strings.TrimPrefix(k, "net.ipv4.")+"="+v)
			}
		}
		if len(set) > 0 {
			out = append(out, Finding{KindSysctl, filepath.Base(p), p, []string{TCP}, "sets " + strings.Join(set, ", ") + " at boot", true})
		}
	}
	return out
}

func (s System) scanBinaries() []Finding {
	var out []Finding
	for _, n := range legacyBins {
		if p := "/usr/local/bin/" + n; s.exists(p) {
			out = append(out, Finding{KindBinary, n, p, []string{MAC, Hostname}, "script from an old ID-Spoofer version", false})
		}
	}
	if p := "/usr/local/bin/idspoof"; s.exists(p) && s.exists("/usr/bin/idspoof") {
		out = append(out, Finding{KindBinary, "idspoof", p, []string{MAC, Hostname, TCP}, "hides the packaged /usr/bin/idspoof when you type idspoof", true})
	}
	return out
}

// keyfile walks a NetworkManager keyfile and calls fn for each assignment.
func keyfile(body string, fn func(line int, section, key, value string)) {
	sc := bufio.NewScanner(strings.NewReader(body))
	section := ""
	for n := 0; sc.Scan(); n++ {
		l := strings.TrimSpace(sc.Text())
		switch {
		case l == "" || l[0] == '#' || l[0] == ';':
		case l[0] == '[' && strings.HasSuffix(l, "]"):
			section = normSection(l[1 : len(l)-1])
		default:
			if k, v, ok := strings.Cut(l, "="); ok {
				fn(n, section, strings.TrimSpace(k), strings.TrimSpace(v))
			}
		}
	}
}

func normSection(s string) string {
	switch s {
	case "802-11-wireless":
		return "wifi"
	case "802-3-ethernet":
		return "ethernet"
	}
	return s
}

func (s System) scanProfiles() []Finding {
	var out []Finding
	for _, p := range s.glob(profileDir + "/*") {
		body, ok := s.read(p)
		if !ok {
			continue
		}
		var controls, set []string
		keyfile(body, func(_ int, sec, k, v string) {
			if c, hit := profileKeys[sec][k]; hit {
				if !has(controls, c) {
					controls = append(controls, c)
				}
				set = append(set, k+"="+v)
			}
		})
		if len(set) > 0 {
			name := strings.TrimSuffix(filepath.Base(p), ".nmconnection")
			out = append(out, Finding{KindProfile, name, p, controls, "this saved network sets " + strings.Join(set, ", "), true})
		}
	}
	return out
}

func (s System) scanDropins() []Finding {
	var out []Finding
	for _, p := range s.glob("/etc/NetworkManager/conf.d/*.conf") {
		body, ok := s.read(p)
		if !ok {
			continue
		}
		if p == ownDropin {
			if strings.Contains(body, "\n[ipv4]") {
				out = append(out, Finding{KindDropin, filepath.Base(p), p, []string{Hostname},
					"written by ID-Spoofer 2.0.8 and older; NetworkManager ignores it, so the real hostname is sent", true})
			}
			continue
		}
		if strings.HasPrefix(filepath.Base(p), "90-idspoof") {
			continue
		}
		var controls, set []string
		keyfile(body, func(_ int, sec, k, v string) {
			if !strings.HasPrefix(sec, "connection") && !strings.HasPrefix(sec, "main") {
				return
			}
			c := ""
			switch {
			case strings.HasSuffix(k, ".cloned-mac-address"):
				c = MAC
			case strings.Contains(k, ".dhcp-send-hostname"), k == "hostname-mode":
				c = Hostname
			default:
				return
			}
			if !has(controls, c) {
				controls = append(controls, c)
			}
			set = append(set, k+"="+v)
		})
		if len(set) > 0 {
			out = append(out, Finding{KindDropin, filepath.Base(p), p, controls, "sets " + strings.Join(set, ", ") + " for every network", true})
		}
	}
	return out
}

// scanMacchanger covers the Debian and Kali package, whose hook changes every
// interface's MAC when it is switched on.
func (s System) scanMacchanger() []Finding {
	if !s.exists("/etc/network/if-pre-up.d/macchanger") {
		return nil
	}
	var out []Finding
	body, _ := s.read(macHookConf)
	if hookOn(body) {
		out = append(out, Finding{KindHook, "macchanger", macHookConf, []string{MAC}, "changes MACs whenever an interface goes up or down", true})
	}
	held, err := s.Run("apt-mark", "showhold")
	if err == nil && !has(strings.Fields(held), "macchanger") {
		out = append(out, Finding{KindPackage, "macchanger", "/etc/network/if-pre-up.d/macchanger", []string{MAC}, "an update could switch its MAC hook on", false})
	}
	return out
}

func hookOn(body string) bool {
	on := false
	for _, l := range strings.Split(body, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "ENABLE_ON_POST_UP_DOWN="); ok {
			on = strings.Trim(v, `"' `) == "true"
		}
	}
	return on
}

func has(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
