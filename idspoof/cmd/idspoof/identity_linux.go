package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/boot"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/hostname"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/identity"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/mac"
)

func init() {
	rootCmd.AddCommand(&cobra.Command{
		Use: identity.LocksArg, Hidden: true, Annotations: bare, SilenceUsage: true, Args: cobra.MinimumNArgs(1),
		Run: func(_ *cobra.Command, a []string) {
			for _, p := range identity.ClearLocks(a[0], a[1:]) {
				fmt.Println(p)
			}
		},
	})
}

// beginIdentity gives the machine its identity for this boot and returns what
// is left for the daemon to do. It acts only before the network starts; at any
// other time the running system keeps the name and addresses it has.
func beginIdentity(bc boot.Config, isDefault bool) boot.Config {
	if !bc.Enabled() || !bc.Hostname && !bc.MAC {
		return bc
	}
	sys := identity.Host()
	id := sys.BootID()
	saved, _ := stateM.Get("BOOT_ID")
	switch {
	case id != "" && saved == id:
		logger.Info("the identity of this boot stays")
	case sys.Early():
		newIdentity(sys, bc)
		stateM.Set("BOOT_ID", id)
	default:
		logger.Info("the new identity starts with the next boot")
		if isDefault {
			return boot.Config{} // installed a moment ago: change nothing yet
		}
	}
	bc.MAC = false
	return bc
}

func newIdentity(sys identity.System, bc boot.Config) {
	// Nothing of an earlier boot is still in place.
	for _, k := range []string{"SPOOFED_MACS", "ORIG_MACS", "SPOOFED_HOSTNAME", "TUNNEL_PROTOCOL", "TUNNEL_MODE"} {
		stateM.Delete(k)
	}
	log := []any{"persona", bc.Persona}
	if bc.Hostname {
		name := hostname.For(bc.Persona)
		before, _ := stateM.Get("HOSTNAMES")
		orig, err := sys.SetName(name)
		if err != nil {
			logger.Error("the host name was not changed completely", "err", err)
		}
		stateM.Set("ORIG_HOSTNAME", orig)
		stateM.Set("SPOOFED_HOSTNAME", name)
		stateM.Set("HOSTNAMES", identity.Names(before, name))
		sys.ClearLocksForUsers(append(strings.Split(before, ","), orig), func(m string, a ...any) { logger.Info(m, a...) })
		log = append(log, "hostname", name)
	}
	if bc.MAC {
		if sys.NetworkManager() {
			if err := mac.WriteNMPolicy("", ""); err != nil {
				logger.Error("the MAC policy was not written", "err", err)
			} else {
				log = append(log, "mac", "one per card, through NetworkManager")
				go reportMACs()
			}
		} else {
			changed, failed := mac.SetAtBoot()
			for _, f := range failed {
				logger.Warn("a network card kept its address", "card", f)
			}
			if len(changed) > 0 {
				stateM.Set("SPOOFED_MACS", mac.InterfacesToStateString(changed))
			}
			log = append(log, "mac", mac.InterfacesToStateString(changed))
		}
	}
	logger.Info("identity of this boot", log...)
}

// reportMACs writes each card's address to the log once it is connected.
func reportMACs() {
	seen := map[string]bool{}
	for end := time.Now().Add(5 * time.Minute); time.Now().Before(end); time.Sleep(3 * time.Second) {
		ifs, _ := net.Interfaces()
		for _, i := range ifs {
			st, _ := os.ReadFile(filepath.Join("/sys/class/net", i.Name, "operstate"))
			if seen[i.Name] || !mac.Physical(i.Name) || strings.TrimSpace(string(st)) != "up" {
				continue
			}
			seen[i.Name] = true
			now := i.HardwareAddr.String()
			if strings.EqualFold(now, hardwareMACs()[i.Name]) {
				logger.Warn("a network card uses its own address; see `idspoof takeover --check`", "card", i.Name)
				continue
			}
			logger.Info("network card connected", "card", i.Name, "mac", now)
		}
	}
}

// restoreName explains what happens to the name. Changing it under a running
// desktop would cut that off from its own display.
func restoreName() {
	orig, _ := stateM.Get("ORIG_HOSTNAME")
	name, _ := stateM.Get("SPOOFED_HOSTNAME")
	if now, _ := os.Hostname(); name == "" || now != name {
		return
	}
	fmt.Printf("The host name stays %s until you restart.\n", name)
	if bc, _, err := boot.LoadOrDefault(bootConfigPath); err == nil && bc.Enabled() && bc.Hostname {
		fmt.Printf("To go back to %s for good: sudo idspoof boot off, then restart.\n", orig)
	}
}

func installBoot() error {
	if out, err := exec.Command("systemctl", "enable", "idspoof.service").CombinedOutput(); err != nil {
		return errors.New("switching on the service failed; install ID-Spoofer from its package first: " + strings.TrimSpace(string(out)))
	}
	return nil
}

// removeBoot leaves the service in place: it idles when switched off, and may
// still start a tunnel one day.
func removeBoot() error { return identity.Host().Forget() }

func serveDaemon(run func(ctxDone) error) error { return untilSignal(run) }
