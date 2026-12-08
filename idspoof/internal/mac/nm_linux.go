package mac

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Where NetworkManager runs the network, it must also choose the MAC address:
// an address set behind its back is replaced at the next connection, and
// taking the link down under it resets the Wi-Fi driver. So ID-Spoofer tells
// it what to do, in a file that a reboot removes.

// NMFile is that file.
const NMFile = "/run/NetworkManager/conf.d/95-idspoof-mac.conf"

// nmPolicy makes every network card use one random address per boot. salt
// makes a new set within the same boot.
func nmPolicy(salt string) string {
	return `# Written by ID-Spoofer. Gone after a reboot.
# Every network card gets its own random address, which stays until then.
[connection-idspoof-mac]
connection.stable-id=${BOOT}/${DEVICE}` + salt + `
ethernet.cloned-mac-address=stable
wifi.cloned-mac-address=stable
`
}

// WriteNMPolicy puts the policy in place below root. NetworkManager reads it
// when it starts.
func WriteNMPolicy(root, salt string) error {
	p := filepath.Join(root, NMFile)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(nmPolicy(salt)), 0o644)
}

// nmDevices lists the cards NetworkManager manages and whether each is
// connected.
func nmDevices() map[string]bool {
	out, err := exec.Command("nmcli", "-t", "-f", "DEVICE,TYPE,STATE", "device").Output()
	if err != nil {
		return nil
	}
	devs := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.SplitN(strings.TrimSpace(l), ":", 3)
		if len(f) == 3 && (f[1] == "ethernet" || f[1] == "wifi") && !strings.HasPrefix(f[2], "unmanaged") {
			devs[f[0]] = strings.HasPrefix(f[2], "connected")
		}
	}
	return devs
}

// reconnect makes NetworkManager read its settings again and connect anew.
func reconnect(devs map[string]bool) error {
	if out, err := exec.Command("nmcli", "general", "reload", "conf").CombinedOutput(); err != nil {
		return fmt.Errorf("nmcli reload: %s", strings.TrimSpace(string(out)))
	}
	for d, connected := range devs {
		if connected {
			exec.Command("nmcli", "device", "disconnect", d).Run()
			exec.Command("nmcli", "--wait", "45", "device", "connect", d).Run()
		}
	}
	return nil
}

// applyNM gives the given cards new addresses through NetworkManager.
func applyNM(devs map[string]bool, ifaces []InterfaceMAC) ([]InterfaceMAC, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	if err := WriteNMPolicy("", "/"+hex.EncodeToString(b)); err != nil {
		return nil, err
	}
	if err := reconnect(devs); err != nil {
		os.Remove(NMFile)
		return nil, err
	}
	time.Sleep(200 * time.Millisecond)
	var changed []InterfaceMAC
	for _, i := range ifaces {
		if now := currentMAC(i.Name); now != "" && !strings.EqualFold(now, i.MAC) {
			changed = append(changed, InterfaceMAC{i.Name, now})
		} else if devs[i.Name] {
			return changed, fmt.Errorf("%s kept its address: the saved network may set one itself (see `idspoof takeover --check`)", i.Name)
		}
	}
	return changed, nil
}

// restoreNM hands the choice back to NetworkManager's own settings.
func restoreNM(devs map[string]bool) error {
	if err := os.Remove(NMFile); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return reconnect(devs)
}

// Physical reports whether a network card is hardware and not a bridge, tunnel
// or container link.
func Physical(name string) bool {
	_, err := os.Stat(filepath.Join("/sys/class/net", name, "device"))
	return err == nil
}

// SetAtBoot gives every card a new address before the network starts, on
// machines without NetworkManager. Cards that refuse are reported.
func SetAtBoot() (changed []InterfaceMAC, failed []string) {
	ents, _ := os.ReadDir("/sys/class/net")
	for _, e := range ents {
		if !Physical(e.Name()) {
			continue
		}
		m := GenerateRandom()
		if out, err := exec.Command("ip", "link", "set", "dev", e.Name(), "address", m).CombinedOutput(); err != nil {
			failed = append(failed, e.Name()+": "+strings.TrimSpace(string(out)))
			continue
		}
		changed = append(changed, InterfaceMAC{e.Name(), strings.ToLower(m)})
	}
	return changed, failed
}
