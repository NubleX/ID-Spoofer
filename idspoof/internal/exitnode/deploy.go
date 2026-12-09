package exitnode

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/profile"
)

// Remote runs shell scripts on another machine.
type Remote interface {
	Run(script string, stdin io.Reader) (string, error)
}

// Target is what was found out about the other machine.
type Target struct {
	OS, Arch string // Go names
	Root     bool   // commands run as root, directly or through sudo
	sudo     string
	Systemd  bool
	Termux   bool
	Dir      string // state directory
	Bin      string // where the program goes
}

const probeScript = `echo "sys=$(uname -s) $(uname -m)"
echo "uid=$(id -u)"
echo "home=$HOME"
echo "prefix=$PREFIX"
[ -d /run/systemd/system ] && echo systemd=1
[ "$(id -u)" != 0 ] && command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null && echo sudo=1
true
`

var safePath = regexp.MustCompile(`^/[A-Za-z0-9_./-]+$`)

// Probe looks at the other machine without changing it.
func Probe(r Remote) (Target, error) {
	out, err := r.Run(probeScript, nil)
	if err != nil {
		return Target{}, err
	}
	v := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, val, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			v[k] = val
		}
	}
	sys := strings.Fields(v["sys"])
	if len(sys) != 2 {
		return Target{}, errors.New("the other machine did not say what it is")
	}
	t := Target{Termux: strings.Contains(v["prefix"], "com.termux"), Systemd: v["systemd"] == "1", Root: v["uid"] == "0"}
	switch strings.ToLower(sys[0]) {
	case "linux":
		t.OS = "linux"
		if t.Termux {
			t.OS = "android"
		}
	case "darwin":
		t.OS = "darwin"
	default:
		return t, fmt.Errorf("%s is not supported as an exit", sys[0])
	}
	switch sys[1] {
	case "x86_64", "amd64":
		t.Arch = "amd64"
	case "aarch64", "arm64":
		t.Arch = "arm64"
	default:
		return t, fmt.Errorf("there is no build for %s", sys[1])
	}
	if !t.Root && v["sudo"] == "1" {
		t.Root, t.sudo = true, "sudo -n "
	}
	switch {
	case t.Root && !t.Termux:
		t.Dir, t.Bin = "/var/lib/idspoof-exit", "/usr/local/bin/idspoof-exit"
	case safePath.MatchString(v["home"]):
		t.Dir = v["home"] + "/.local/share/idspoof-exit"
		t.Bin = t.Dir + "/idspoof"
	default:
		return t, errors.New("the home directory on the other machine has an unusual name")
	}
	return t, nil
}

// The exit needs no privilege at all, so the service has none.
const unit = `[Unit]
Description=ID-Spoofer exit
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%s exit run --state-dir %s
Restart=on-failure
RestartSec=3
CapabilityBoundingSet=%s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=%s
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
`

// kernelUnit gives the service what forwarding needs: the right to change the
// network, the tunnel device and one kernel setting.
func kernelUnit(u, caps string) string {
	return strings.NewReplacer(
		"CapabilityBoundingSet="+caps+"\n", "CapabilityBoundingSet="+strings.TrimSpace(caps+" CAP_NET_ADMIN CAP_NET_RAW")+"\n",
		"PrivateDevices=yes\n", "DevicePolicy=closed\nDeviceAllow=/dev/net/tun rw\n",
		"ProtectKernelTunables=yes\n", "",
		"ProtectSystem=strict\n", "ProtectSystem=full\n",
	).Replace(u)
}

func (t Target) run(r Remote, script string, stdin io.Reader) (string, error) {
	if t.sudo != "" {
		script = t.sudo + "sh -c " + shQuote(script)
	}
	return r.Run(script, stdin)
}

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Options for Deploy.
type Options struct {
	Endpoint string // host[:port] as clients will use it
	Client   string // name of this machine on the exit
	Binary   string // program for the other machine
	Kernel   bool   // forward packets unchanged; needs root on Linux
}

// Deployed is the result of Deploy.
type Deployed struct {
	Target Target
	Config string // WireGuard config for this machine, with its private key
	// Persistent is false when the exit will not start again by itself after
	// a reboot.
	Persistent bool
}

// Deploy installs and starts an exit. The client's private key is made here
// and never sent. Running it again updates the program and adds a client.
func Deploy(r Remote, t Target, o Options, say func(string)) (*Deployed, error) {
	ep, port, err := ParseEndpoint(o.Endpoint)
	if err != nil {
		return nil, err
	}
	if !nameRe.MatchString(o.Client) {
		return nil, errors.New("the client name may use a-z 0-9 . _ - only")
	}
	if port < 1024 && !(t.Root && t.Systemd) {
		return nil, errors.New("ports below 1024 need root on the other machine; choose a higher one")
	}
	if o.Kernel {
		if t.OS != "linux" || !t.Root {
			return nil, errors.New("forwarding packets unchanged needs root on a Linux machine")
		}
		if _, err := t.run(r, "command -v nft >/dev/null && command -v ip >/dev/null && test -e /dev/net/tun", nil); err != nil {
			return nil, errors.New("the other machine needs nftables, iproute2 and /dev/net/tun for this")
		}
	}
	f, err := os.Open(o.Binary)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	say("copying the program")
	if _, err := t.run(r, fmt.Sprintf("set -e; umask 077; mkdir -p %s; cat > %s.new; chmod 755 %s.new; mv %s.new %s", t.Dir, t.Bin, t.Bin, t.Bin, t.Bin), f); err != nil {
		return nil, fmt.Errorf("copying the program: %w", err)
	}
	if out, err := t.run(r, t.Bin+" version", nil); err != nil {
		return nil, fmt.Errorf("the program does not run on the other machine (%s/%s): %w %s", t.OS, t.Arch, err, out)
	}

	say("creating keys")
	priv, pub, err := profile.NewWGKeypair()
	if err != nil {
		return nil, err
	}
	idspoof := fmt.Sprintf("%s --state-dir %s exit ", t.Bin, t.Dir)
	init := "init --endpoint " + ep
	if o.Kernel {
		init += " --kernel"
	}
	if _, err := t.run(r, idspoof+init, nil); err != nil {
		return nil, fmt.Errorf("setting up the exit: %w", err)
	}
	conf, err := t.run(r, idspoof+"add-peer "+o.Client+" --replace --public-key "+pub, nil)
	if err != nil {
		return nil, fmt.Errorf("adding this machine as a client: %w", err)
	}
	conf = strings.Replace(conf, "PUT-THE-PRIVATE-KEY-HERE", priv, 1)

	say("starting the exit")
	d := &Deployed{Target: t, Config: conf}
	if t.Root && t.Systemd {
		caps := ""
		if port < 1024 {
			caps = "CAP_NET_BIND_SERVICE"
		}
		u := fmt.Sprintf(unit, t.Bin, t.Dir, caps, t.Dir)
		if o.Kernel {
			u = kernelUnit(u, caps)
		}
		script := "set -e; cat > /etc/systemd/system/idspoof-exit.service; systemctl daemon-reload; systemctl enable idspoof-exit; systemctl restart idspoof-exit; sleep 1; systemctl is-active idspoof-exit"
		if out, err := t.run(r, script, bytes.NewReader([]byte(u))); err != nil {
			return nil, fmt.Errorf("starting the service: %w %s", err, out)
		}
		d.Persistent = true
		return d, nil
	}
	if err := Start(r, t); err != nil {
		return nil, err
	}
	return d, nil
}

// Start runs an installed exit, or runs it again. A machine without systemd
// does not do that by itself after a restart.
func Start(r Remote, t Target) error {
	if t.Root && t.Systemd {
		if out, err := t.run(r, "systemctl restart idspoof-exit && sleep 1 && systemctl is-active idspoof-exit", nil); err != nil {
			return fmt.Errorf("starting the service: %w %s", err, out)
		}
		return nil
	}
	if st, err := State(r, t); err != nil || st == StateMissing {
		return errors.Join(err, errors.New("no exit is installed there"))
	}
	idspoof := fmt.Sprintf("%s --state-dir %s exit ", t.Bin, t.Dir)
	script := stopScript(t) + fmt.Sprintf(`command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock
nohup %srun >%s/exit.log 2>&1 </dev/null &
echo $! >%s/exit.pid
sleep 1
kill -0 $(cat %s/exit.pid) || { cat %s/exit.log; exit 1; }
`, idspoof, t.Dir, t.Dir, t.Dir, t.Dir)
	if out, err := t.run(r, script, nil); err != nil {
		return fmt.Errorf("starting the exit: %w %s", err, out)
	}
	return nil
}

// What State reports.
const (
	StateRunning = "running"
	StateStopped = "stopped"
	StateMissing = "not installed"
)

// State asks whether the exit is there and running.
func State(r Remote, t Target) (string, error) {
	out, err := t.run(r, fmt.Sprintf(`if [ ! -x %s ]; then echo missing
elif systemctl is-active --quiet idspoof-exit 2>/dev/null; then echo running
else p=$(cat %s/exit.pid 2>/dev/null); if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then echo running; else echo stopped; fi; fi`, t.Bin, t.Dir), nil)
	if err != nil {
		return "", err
	}
	switch strings.TrimSpace(out) {
	case "running":
		return StateRunning, nil
	case "stopped":
		return StateStopped, nil
	}
	return StateMissing, nil
}

// stopScript ends a background exit started earlier. The command line is
// checked so that a reused process number is never killed.
func stopScript(t Target) string {
	return fmt.Sprintf(`p=$(cat %s/exit.pid 2>/dev/null)
if [ -n "$p" ] && tr '\0' ' ' </proc/$p/cmdline 2>/dev/null | grep -q 'exit run'; then kill $p; sleep 1; fi
`, t.Dir)
}

// Uninstall removes the exit, its keys and its service.
func Uninstall(r Remote, t Target) error {
	script := stopScript(t)
	if t.Root && t.Systemd {
		script = "systemctl disable --now idspoof-exit 2>/dev/null; rm -f /etc/systemd/system/idspoof-exit.service; systemctl daemon-reload\n"
	}
	script += fmt.Sprintf("rm -f %s; rm -rf %s\n", t.Bin, t.Dir)
	_, err := t.run(r, script, nil)
	return err
}
