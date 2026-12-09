//go:build linux

package netident

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// DHCP configuration drop-in paths for various DHCP clients.
const (
	dhclientConfDir = "/etc/dhcp/dhclient.conf.d"
	dhclientConf    = "/etc/dhcp/dhclient.conf"
	nmDispatchDir   = "/etc/NetworkManager/conf.d"
	nmRunDir        = "/run/NetworkManager/conf.d"
	dropinName      = "90-idspoof-persona.conf"
)

// applyDHCP configures the DHCP client to announce the persona hostname
// and optionally the vendor class (Option 60). This makes DHCP fingerprinting
// tools (fingerbank, etc.) see the target OS without changing the actual
// system hostname.
func applyDHCP(p *Persona, snap *Snapshot) error {
	if p.Hostname == "" {
		return nil
	}

	// Try NetworkManager first (most modern distros).
	if nmActive() {
		return applyDHCPNetworkManager(p, snap)
	}

	// Fall back to dhclient.
	return applyDHCPDhclient(p, snap)
}

// applyDHCPNetworkManager sets the vendor class. NetworkManager announces the
// machine's own name and takes no other as a general setting, so the name
// comes from the boot identity.
func applyDHCPNetworkManager(p *Persona, snap *Snapshot) error {
	removeOldDHCP()
	path := filepath.Join(nmRunDir, dropinName)
	if p.DHCPVendorClass == "" {
		os.Remove(path)
	} else {
		if err := os.MkdirAll(nmRunDir, 0o755); err != nil {
			return err
		}
		content := fmt.Sprintf("# Written by ID-Spoofer for the %s persona. Gone after a reboot.\n[connection-idspoof-persona]\nipv4.dhcp-vendor-class-identifier=%s\n", p.Type, p.DHCPVendorClass)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			return fmt.Errorf("writing the NetworkManager setting: %w", err)
		}
		snap.DHCPConfigModified = path
	}
	exec.Command("nmcli", "general", "reload", "conf").Run() // fails at boot, when it is not needed
	return nil
}

// removeOldDHCP deletes what versions before 2.0.9 wrote. NetworkManager
// rejected those settings, so the real name was announced.
func removeOldDHCP() {
	for _, n := range []string{dropinName, "90-idspoof-windows.conf"} {
		os.Remove(filepath.Join(nmDispatchDir, n))
	}
	os.Remove("/etc/dhcp/dhclient-enter-hooks.d/idspoof-vendor")
}

// applyDHCPDhclient modifies dhclient.conf directly.
func applyDHCPDhclient(p *Persona, snap *Snapshot) error {
	if _, err := os.Stat(dhclientConf); os.IsNotExist(err) {
		// No dhclient.conf to modify.
		return nil
	}

	// Back up original.
	backup := dhclientConf + ".idspoof.bak"
	if _, err := os.Stat(backup); os.IsNotExist(err) {
		data, err := os.ReadFile(dhclientConf)
		if err == nil {
			os.WriteFile(backup, data, 0o644)
		}
	}
	snap.DHCPConfigBackup = backup

	// Read existing config.
	data, err := os.ReadFile(dhclientConf)
	if err != nil {
		return fmt.Errorf("reading dhclient.conf: %w", err)
	}

	// Append our settings (idempotent — check for marker).
	marker := "# BEGIN ID-Spoofer persona"
	if strings.Contains(string(data), marker) {
		return nil // Already configured.
	}

	addition := fmt.Sprintf("\n%s\nsend host-name \"%s\";\n", marker, p.Hostname)
	if p.DHCPVendorClass != "" {
		addition += fmt.Sprintf("send vendor-class-identifier \"%s\";\n", p.DHCPVendorClass)
	}
	addition += "# END ID-Spoofer persona\n"

	if err := os.WriteFile(dhclientConf, append(data, []byte(addition)...), 0o644); err != nil {
		return fmt.Errorf("writing dhclient.conf: %w", err)
	}

	snap.DHCPConfigModified = dhclientConf
	return nil
}

// restoreDHCP removes DHCP modifications.
func restoreDHCP(snap *Snapshot) {
	os.Remove(filepath.Join(nmRunDir, dropinName))
	removeOldDHCP()

	// Restore dhclient.conf from backup.
	if snap.DHCPConfigBackup != "" {
		if data, err := os.ReadFile(snap.DHCPConfigBackup); err == nil {
			os.WriteFile(dhclientConf, data, 0o644)
			os.Remove(snap.DHCPConfigBackup)
		}
	}

	exec.Command("nmcli", "general", "reload", "conf").Run()
}

// nmActive reports whether NetworkManager runs the network, or will once this
// boot gets that far.
func nmActive() bool {
	if exec.Command("systemctl", "is-active", "--quiet", "NetworkManager.service").Run() == nil {
		return true
	}
	return exec.Command("systemctl", "is-enabled", "--quiet", "NetworkManager.service").Run() == nil
}
