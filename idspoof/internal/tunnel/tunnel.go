// Package tunnel maps the names used by `apply --tunnel`, the boot profile and
// the TUI to connections of the vpn package.
package tunnel

// Mode controls how traffic is routed through the tunnel.
type Mode string

const (
	// ModeTransparent redirects all system traffic through the tunnel
	// with routes.
	ModeTransparent Mode = "transparent"
	// ModeSocks exposes a local SOCKS5 proxy. The user configures
	// applications to use it manually.
	ModeSocks Mode = "socks"
)

// Status reports the current state of a tunnel.
type Status struct {
	Running  bool
	Protocol string
	Mode     Mode
	Endpoint string // e.g., "socks5://127.0.0.1:9050"
	Details  string
}

// Tunnel is the interface all protocol implementations must satisfy.
type Tunnel interface {
	// Name returns the human-readable protocol name.
	Name() string

	// Available checks whether the required system binary exists.
	Available() bool

	// Start launches the tunnel process and configures routing.
	// cfg holds protocol-specific settings (config file path, etc.).
	Start(mode Mode, cfg map[string]string) error

	// Stop tears down the tunnel, kills processes, and removes iptables rules.
	Stop() error

	// Status returns the current tunnel state.
	Status() Status
}

// Registry maps protocol names to tunnel constructors.
var Registry = map[string]func() Tunnel{
	"wireguard":    func() Tunnel { return &vpnTunnel{"wireguard", "WireGuard", nil} },
	"tor":          func() Tunnel { return &vpnTunnel{"tor", "Tor", []string{"tor"}} },
	"i2p":          func() Tunnel { return &vpnTunnel{"i2p", "I2P", []string{"i2pd"}} },
	"ssh":          func() Tunnel { return &vpnTunnel{"ssh", "SSH", []string{"ssh"}} },
	"shadowsocks":  func() Tunnel { return &vpnTunnel{"shadowsocks", "Shadowsocks", nil} },
	"quic":         func() Tunnel { return &vpnTunnel{"quic", "Hysteria2 (QUIC)", []string{"hysteria", "hysteria2"}} },
	"tor-over-vpn": func() Tunnel { return &vpnTunnel{"tor-over-vpn", "Tor over VPN", []string{"tor"}} },
	"tun2socks":    func() Tunnel { return &tun2socksTunnel{} },
}

// Get returns a tunnel instance by protocol name, or nil if unknown.
func Get(name string) Tunnel {
	if fn, ok := Registry[name]; ok {
		return fn()
	}
	return nil
}

// AvailableProtocols returns a map of protocol name → available (binary exists).
func AvailableProtocols() map[string]bool {
	result := make(map[string]bool, len(Registry))
	for name, fn := range Registry {
		result[name] = fn().Available()
	}
	return result
}
