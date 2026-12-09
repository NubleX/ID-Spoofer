package spoofer

import (
	"github.com/NubleX/ID-Spoofer/idspoof/internal/netident"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/tunnel"
)

// Operation names for the result set.
const (
	OpMAC      = "mac"
	OpNetIdent = "netident"
	OpSysInfo  = "sysinfo"
	OpTunnel   = "tunnel"
)

// Result captures the outcome of a single spoofing operation.
type Result struct {
	Operation string
	Success   bool
	Details   string
	Err       error
}

// Options controls which operations to run.
type Options struct {
	MAC         bool
	NetIdent    bool
	PersonaType netident.PersonaType // "windows" | "macos" | "ios" (default: "windows")
	// Hostname is the name the machine has for this boot. Empty: the persona
	// announces none of its own.
	Hostname   string
	SysInfo    bool
	Tunnel     string // tunnel protocol name ("tor", "wireguard", etc.) or "" for none
	TunnelMode string // "transparent" or "socks" (default: "transparent")
	TunnelCfg  string // path to tunnel config file
	TunnelKill bool   // with the kill switch, confirmed earlier
	// TunnelTrial leaves the kill switch on trial until vpn.Confirm.
	TunnelTrial bool
	TunnelWith  []string // tor or i2p next to the tunnel, for .onion and .i2p
	// TunnelThrough are connections the tunnel runs inside, first one first.
	TunnelThrough []tunnel.Hop
	TunnelWrap    string // how WireGuard is carried: udp, quic, tls or "" for any
	DryRun        bool
	Quiet         bool
	// SkipTunnel makes Restore leave a running tunnel alone (scoped restore).
	SkipTunnel bool
	NoDaemon   bool // netident: don't start the rewriter daemon; an external manager owns the queue
}

// AllOps returns an Options that enables every operation (except tunnel).
func AllOps() Options {
	return Options{MAC: true, NetIdent: true, SysInfo: true, PersonaType: netident.PersonaWindows}
}
