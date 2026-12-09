// Package spoofer orchestrates all spoofing operations across the platform.
package spoofer

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/hostname"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/logging"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/mac"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/netident"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/netrecon"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/platform"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/state"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/tunnel"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/ui"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/vpn"
)

// Orchestrator runs selected spoofing operations using the platform's spoofers.
type Orchestrator struct {
	plat    platform.Platform
	state   state.Manager
	logger  *logging.Logger
	tunnelM *tunnel.Manager
}

// New creates an Orchestrator.
func New(plat platform.Platform, st state.Manager, logger *logging.Logger) *Orchestrator {
	return &Orchestrator{plat: plat, state: st, logger: logger, tunnelM: tunnel.NewManager()}
}

// Apply runs the spoofing operations described by opts. Returns one Result per operation.
// Before executing, it runs a network recon probe and logs any warnings.
func (o *Orchestrator) Apply(opts Options) []Result {
	var results []Result

	// Pre-flight: detect existing VPNs/tunnels that may conflict.
	if warnings := o.preflight(opts); len(warnings) > 0 {
		for _, w := range warnings {
			o.logger.Warn("pre-flight", "warning", w)
			if !opts.Quiet {
				fmt.Printf("  %s %s\n", ui.Yellow("!"), w)
			}
		}
	}

	if opts.MAC {
		results = append(results, o.applyMAC(opts.DryRun, opts.Quiet))
	}
	if opts.NetIdent {
		results = append(results, o.applyNetIdent(opts))
	}
	if opts.SysInfo {
		results = append(results, o.applySysInfo(opts.DryRun, opts.Quiet))
	}
	if opts.Tunnel != "" && opts.Tunnel != "none" {
		results = append(results, o.applyTunnel(opts))
	}
	return results
}

// Restore rolls back saved state for the selected operations.
func (o *Orchestrator) Restore(opts Options) []Result {
	var results []Result

	if opts.MAC {
		results = append(results, o.restoreMAC(opts.Quiet))
	}
	if opts.NetIdent {
		results = append(results, o.restoreNetIdent(opts.Quiet))
	}
	// Stop any active tunnel on restore unless the caller scoped it out.
	if !opts.SkipTunnel {
		results = append(results, o.restoreTunnel(opts.Quiet))
	}
	return results
}

// MACTargets lists the interfaces the MAC spoofer would change, sorted.
func (o *Orchestrator) MACTargets() []string {
	ifaces, err := o.plat.MACSpoofer().ListInterfaces()
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(ifaces))
	for _, i := range ifaces {
		names = append(names, i.Name)
	}
	sort.Strings(names)
	return names
}

// TunnelStatus reports the running tunnel, including one started by an
// earlier idspoof invocation.
func (o *Orchestrator) TunnelStatus() tunnel.Status {
	if st := o.tunnelM.CurrentStatus(); st.Running {
		return st
	}
	if st := tunnel.Session(); st.Running {
		return st
	}
	if t := o.savedTunnel(); t != nil {
		return t.Status()
	}
	return tunnel.Status{Protocol: "none"}
}

// savedTunnel returns the tunnel recorded by whichever command started it.
func (o *Orchestrator) savedTunnel() tunnel.Tunnel {
	proto, _ := o.state.Get("TUNNEL_PROTOCOL")
	return tunnel.Get(proto)
}

// --- MAC ---

func (o *Orchestrator) applyMAC(dry, quiet bool) Result {
	ms := o.plat.MACSpoofer()

	ifaces, err := ms.ListInterfaces()
	if err != nil {
		return Result{Operation: OpMAC, Err: fmt.Errorf("listing interfaces: %w", err)}
	}

	if !quiet {
		ui.Progress("Discovering network interfaces...", 10)
	}

	// A dry run must not touch state: overwriting ORIG_MACS while the MACs
	// are already spoofed would destroy the restore baseline.
	if dry {
		details := "would change MACs for:"
		for _, i := range ifaces {
			details += fmt.Sprintf("\n  %s (%s)", i.Name, i.MAC)
		}
		return Result{Operation: OpMAC, Success: true, Details: details}
	}

	// Save originals to state before changing. Keep any already-saved
	// original: after a daemon restart the live MACs are the spoofed ones.
	savedStr, _ := o.state.Get("ORIG_MACS")
	origState := mac.InterfacesToStateString(mac.MergeOriginals(mac.InterfacesFromStateString(savedStr), ifaces))
	if err := o.state.Set("ORIG_MACS", origState); err != nil {
		o.logger.Warn("could not persist original MACs", "err", err)
	}

	if !quiet {
		ui.Progress("Changing MAC addresses...", 60)
	}

	changed, err := ms.Apply(ifaces)
	if err != nil {
		o.logger.Error("MAC spoofing failed", "err", err)
		return Result{Operation: OpMAC, Err: err}
	}

	// Record the interfaces that now carry spoofed MACs so status can
	// mark a live MAC as spoofed only when it matches a value we set.
	if len(changed) > 0 {
		if err := o.state.Set("SPOOFED_MACS", mac.InterfacesToStateString(changed)); err != nil {
			o.logger.Warn("could not persist spoofed MACs", "err", err)
		}
	}

	if !quiet {
		ui.Progress("MAC address spoofing complete", 100)
	}

	details := ""
	for _, i := range changed {
		details += fmt.Sprintf("%s -> %s\n", i.Name, i.MAC)
	}
	return Result{Operation: OpMAC, Success: true, Details: details}
}

func (o *Orchestrator) restoreMAC(quiet bool) Result {
	// Without saved addresses there may still be a policy of the boot identity
	// to remove, so an empty list goes on.
	origStr, _ := o.state.Get("ORIG_MACS")
	ifaces := mac.InterfacesFromStateString(origStr)

	ms := o.plat.MACSpoofer()
	if err := ms.Restore(ifaces); err != nil {
		return Result{Operation: OpMAC, Err: err}
	}
	// Restored: drop the baseline so the next apply records fresh originals.
	o.state.Delete("ORIG_MACS")
	o.state.Delete("SPOOFED_MACS") // live MACs are original again
	if !quiet {
		ui.Progress("MAC addresses restored", 100)
	}
	return Result{Operation: OpMAC, Success: true, Details: "restored"}
}

// --- Network Identity (replaces hostname + fingerprint) ---

func (o *Orchestrator) applyNetIdent(opts Options) Result {
	dry, quiet := opts.DryRun, opts.Quiet
	ns := o.plat.NetIdentSpoofer()
	// The Linux spoofer tracks its NFQUEUE rewriter daemon via a pid file
	// in the state directory — tell it where that is.
	if sd, ok := ns.(netident.StateDirAware); ok {
		sd.SetStateDir(o.state.Dir())
	}

	// A caller that runs the rewriter under an external process manager
	// (a systemd service) keeps the NFQUEUE rule but skips spawning the
	// detached helper.
	if rsc, ok := ns.(netident.RewriterSpawnControl); ok {
		rsc.SetNoDaemon(opts.NoDaemon)
	}

	// Snapshot current state for rollback.
	snap, err := ns.Current()
	if err != nil {
		return Result{Operation: OpNetIdent, Err: fmt.Errorf("reading current state: %w", err)}
	}

	// Persist original values to the state file for a later restore —
	// but only capture them on the FIRST apply. When a persona is
	// already active (re-apply without a restore in between), the live
	// values are the spoofed ones; overwriting the saved baseline with
	// them would make every later restore "restore" the persona's
	// values, leaving the system fingerprinted forever.
	if _, exists := o.state.Get("ORIG_TTL"); !exists {
		o.state.Set("ORIG_TTL", itoa(snap.TTL))
		o.state.Set("ORIG_TCP_TIMESTAMPS", itoa(snap.TCPTimestamps))
		o.state.Set("ORIG_TCP_WINDOW_SCALING", itoa(snap.TCPWindowScaling))
		o.state.Set("ORIG_TCP_SACK", itoa(snap.TCPSACK))
		o.state.Set("ORIG_TCP_ECN", itoa(snap.TCPECN))
		o.state.Set("ORIG_TCP_RFC1337", itoa(snap.TCPRFC1337))
		o.state.Set("ORIG_RMEM_DEFAULT", itoa(snap.RmemDefault))
		o.state.Set("ORIG_RMEM_MAX", itoa(snap.RmemMax))
		o.state.Set("ORIG_WMEM_DEFAULT", itoa(snap.WmemDefault))
		o.state.Set("ORIG_WMEM_MAX", itoa(snap.WmemMax))
	}
	o.state.Set("STATE_VERSION", "2")

	// Determine persona type (default to Windows).
	pt := opts.PersonaType
	if pt == "" {
		pt = netident.PersonaWindows
	}

	// The name announced by DHCP. Where the boot identity is in place it is
	// the machine's name already.
	dhcpHostname := opts.Hostname
	if dhcpHostname == "" {
		if n, ok := o.state.Get("SPOOFED_HOSTNAME"); ok && n != "" {
			dhcpHostname = n
		} else {
			dhcpHostname = hostname.For(string(pt))
		}
	}
	persona := netident.For(pt, dhcpHostname)

	tsStatus := "disabled"
	if persona.TCPTimestamps == 1 {
		tsStatus = "enabled"
	}

	if !quiet {
		ui.Progress(fmt.Sprintf("Applying %s network persona...", pt), 20)
		fmt.Printf("  DHCP hostname:   %s (system hostname unchanged)\n", dhcpHostname)
		fmt.Printf("  TTL:             %d\n", persona.TTL)
		fmt.Printf("  TCP timestamps:  %s\n", tsStatus)
		fmt.Printf("  TCP window:      65535 (wscale=%d)\n", persona.WScale)
		fmt.Printf("  MSS:             %d\n", persona.MSS)
		if persona.DHCPVendorClass != "" {
			fmt.Printf("  DHCP vendor:     %s\n", persona.DHCPVendorClass)
		}
		fmt.Printf("  NFQUEUE:         IP ID rewrite + TCP options reorder (%s layout)\n", pt)
	}

	if dry {
		return Result{Operation: OpNetIdent, Success: true,
			Details: fmt.Sprintf("would apply %s persona (DHCP: %s, TTL=%d, MSS=1460, wscale=%d)", pt, dhcpHostname, persona.TTL, persona.WScale)}
	}

	// Save persona type for restore.
	o.state.Set("PERSONA_TYPE", string(pt))

	if !quiet {
		ui.Progress("Configuring TCP/IP stack + iptables + NFQUEUE...", 50)
	}

	vpn.Reshape(o.state.Dir(), string(pt)) // a tunnel that is already up
	if err := ns.Apply(persona); err != nil {
		o.logger.Warn("network persona applied with warnings", "err", err)
		return Result{Operation: OpNetIdent, Success: true,
			Details: fmt.Sprintf("%s persona active (partial): %v", pt, err)}
	}

	if !quiet {
		ui.Progress("Network persona applied", 100)
	}

	return Result{Operation: OpNetIdent, Success: true,
		Details: fmt.Sprintf("%s persona active — DHCP hostname: %s, TTL=%d, MSS=1460, timestamps=%s, wscale=%d", pt, dhcpHostname, persona.TTL, tsStatus, persona.WScale)}
}

func (o *Orchestrator) restoreNetIdent(quiet bool) Result {
	ns := o.plat.NetIdentSpoofer()
	// Same for restore: StopRewriterDaemon needs the state directory.
	if sd, ok := ns.(netident.StateDirAware); ok {
		sd.SetStateDir(o.state.Dir())
	}

	// Rebuild snapshot from saved state.
	snap := &netident.Snapshot{
		IPTablesRulesAdded: true, // assume rules were added
	}
	snap.TTL = atoi(o.stateGet("ORIG_TTL", "64"))
	snap.TCPTimestamps = atoi(o.stateGet("ORIG_TCP_TIMESTAMPS", "1"))
	snap.TCPWindowScaling = atoi(o.stateGet("ORIG_TCP_WINDOW_SCALING", "1"))
	snap.TCPSACK = atoi(o.stateGet("ORIG_TCP_SACK", "1"))
	snap.TCPECN = atoi(o.stateGet("ORIG_TCP_ECN", "0"))
	snap.TCPRFC1337 = atoi(o.stateGet("ORIG_TCP_RFC1337", "1"))
	snap.RmemDefault = atoi(o.stateGet("ORIG_RMEM_DEFAULT", "212992"))
	snap.RmemMax = atoi(o.stateGet("ORIG_RMEM_MAX", "212992"))
	snap.WmemDefault = atoi(o.stateGet("ORIG_WMEM_DEFAULT", "212992"))
	snap.WmemMax = atoi(o.stateGet("ORIG_WMEM_MAX", "212992"))

	if err := ns.Restore(snap); err != nil {
		return Result{Operation: OpNetIdent, Err: err}
	}

	// The baseline keys only mean anything while a persona is active:
	// a successful restore puts the system back at its original values,
	// so drop them. The next apply re-captures a fresh baseline, and
	// corrupted or stale saved values cannot survive a cycle.
	for _, key := range []string{
		"ORIG_TTL", "ORIG_TCP_TIMESTAMPS", "ORIG_TCP_WINDOW_SCALING",
		"ORIG_TCP_SACK", "ORIG_TCP_ECN", "ORIG_TCP_RFC1337",
		"ORIG_RMEM_DEFAULT", "ORIG_RMEM_MAX", "ORIG_WMEM_DEFAULT", "ORIG_WMEM_MAX",
		"PERSONA_TYPE",
	} {
		o.state.Delete(key)
	}
	vpn.Reshape(o.state.Dir(), "")

	if !quiet {
		ui.Progress("Network persona restored to original", 100)
	}
	return Result{Operation: OpNetIdent, Success: true, Details: "restored original TCP/IP profile"}
}

// --- SysInfo ---

func (o *Orchestrator) applySysInfo(dry, quiet bool) Result {
	ss := o.plat.SystemInfoSpoofer()
	info, err := ss.Generate()
	if err != nil {
		return Result{Operation: OpSysInfo, Err: err}
	}

	if !quiet {
		ui.Progress("Generating system profile...", 50)
	}

	if dry {
		return Result{Operation: OpSysInfo, Success: true, Details: fmt.Sprintf("would display: %s %s", info.Manufacturer, info.Product)}
	}

	if err := ss.Apply(info); err != nil {
		return Result{Operation: OpSysInfo, Err: err}
	}

	if !quiet {
		ui.Progress("System info generation complete", 100)
	}
	return Result{Operation: OpSysInfo, Success: true, Details: fmt.Sprintf("%s %s (serial: %s)", info.Manufacturer, info.Product, info.Serial)}
}

// --- Tunnel ---

func (o *Orchestrator) applyTunnel(opts Options) Result {
	mode := tunnel.ModeTransparent
	if opts.TunnelMode == "socks" {
		mode = tunnel.ModeSocks
	}

	t := tunnel.Get(opts.Tunnel)
	if why := tunnel.Retired[opts.Tunnel]; why != "" {
		return Result{Operation: OpTunnel, Err: fmt.Errorf("%s", why)}
	}
	if t == nil {
		return Result{Operation: OpTunnel, Err: fmt.Errorf("unknown tunnel: %s", opts.Tunnel)}
	}

	if !t.Available() {
		return Result{Operation: OpTunnel, Err: fmt.Errorf("%s: required binary not found (install it first)", t.Name())}
	}

	if opts.DryRun {
		return Result{Operation: OpTunnel, Success: true,
			Details: fmt.Sprintf("would start %s tunnel (mode=%s)", t.Name(), mode)}
	}

	if !opts.Quiet {
		ui.Progress(fmt.Sprintf("Starting %s tunnel (%s mode)...", t.Name(), mode), 30)
	}

	cfg := map[string]string{"config": opts.TunnelCfg}
	if opts.TunnelKill {
		cfg["kill"] = "yes"
		if opts.TunnelTrial {
			cfg["kill"] = "trial"
		}
	}
	cfg["with"] = strings.Join(opts.TunnelWith, ",")
	cfg["wrap"] = opts.TunnelWrap
	if len(opts.TunnelThrough) > 0 {
		b, err := json.Marshal(opts.TunnelThrough)
		if err != nil {
			return Result{Operation: OpTunnel, Err: err}
		}
		cfg["through"] = string(b)
	}
	if p, ok := o.state.Get("PERSONA_TYPE"); ok {
		cfg["persona"] = p
	}
	if err := o.tunnelM.Start(opts.Tunnel, mode, cfg); err != nil {
		return Result{Operation: OpTunnel, Err: err}
	}

	o.state.Set("TUNNEL_PROTOCOL", opts.Tunnel)
	o.state.Set("TUNNEL_MODE", string(mode))

	if !opts.Quiet {
		ui.Progress("Tunnel active", 100)
	}

	st := o.tunnelM.CurrentStatus()
	return Result{Operation: OpTunnel, Success: true,
		Details: fmt.Sprintf("%s active — %s", t.Name(), st.Endpoint)}
}

func (o *Orchestrator) restoreTunnel(quiet bool) Result {
	st := o.tunnelM.CurrentStatus()
	if !st.Running {
		// A separate `restore` invocation has no in-memory tunnel, so stop
		// the one an earlier command recorded.
		if t := o.savedTunnel(); t != nil && t.Status().Running {
			if err := t.Stop(); err != nil {
				return Result{Operation: OpTunnel, Err: err}
			}
			o.state.Set("TUNNEL_PROTOCOL", "")
			o.state.Set("TUNNEL_MODE", "")
			return Result{Operation: OpTunnel, Success: true, Details: t.Name() + " stopped"}
		}
		// After a failover the session runs another type than the recorded one.
		if s := tunnel.Session(); s.Running {
			if err := tunnel.Get(s.Protocol).Stop(); err != nil {
				return Result{Operation: OpTunnel, Err: err}
			}
			o.state.Set("TUNNEL_PROTOCOL", "")
			o.state.Set("TUNNEL_MODE", "")
			return Result{Operation: OpTunnel, Success: true, Details: s.Protocol + " stopped"}
		}
		return Result{Operation: OpTunnel, Success: true, Details: "no active tunnel"}
	}

	if err := o.tunnelM.Stop(); err != nil {
		return Result{Operation: OpTunnel, Err: err}
	}

	o.state.Set("TUNNEL_PROTOCOL", "")
	o.state.Set("TUNNEL_MODE", "")

	if !quiet {
		ui.Progress("Tunnel stopped", 100)
	}
	return Result{Operation: OpTunnel, Success: true, Details: "tunnel stopped"}
}

// preflight runs a network probe and returns conflict warnings.
func (o *Orchestrator) preflight(opts Options) []string {
	prober := netrecon.NewProber()
	ns, err := prober.Probe()
	if err != nil {
		o.logger.Warn("pre-flight probe failed", "err", err)
		return nil
	}
	return ns.Warnings
}

// Helpers.

func (o *Orchestrator) stateGet(key, fallback string) string {
	if v, ok := o.state.Get(key); ok {
		return v
	}
	return fallback
}

func itoa(v int) string { return strconv.Itoa(v) }
func atoi(s string) int { v, _ := strconv.Atoi(s); return v }
