//go:build darwin || windows

package main

import (
	"errors"
	"fmt"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/boot"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/hostname"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/identity"
)

// beginIdentity gives the machine a new name once per boot. Here the name is
// kept on disk, so the original is remembered until restore puts it back.
func beginIdentity(bc boot.Config, _ bool) boot.Config {
	if !bc.Enabled() || !bc.Hostname {
		return bc
	}
	id := identity.BootID()
	if saved, _ := stateM.Get("BOOT_ID"); id != "" && saved == id {
		logger.Info("the identity of this boot stays")
		bc.MAC = false
		return bc
	}
	if _, ok := stateM.Get("ORIG_HOSTNAME"); !ok {
		stateM.Set("ORIG_HOSTNAME", identity.Current())
	}
	name := hostname.For(bc.Persona)
	switch err := identity.SetName(name); {
	case errors.Is(err, identity.ErrNextBoot):
		logger.Info("new host name", "hostname", name, "note", "Windows uses it after the next restart")
	case err != nil:
		logger.Error("the host name was not changed", "err", err)
	default:
		logger.Info("identity of this boot", "hostname", name, "persona", bc.Persona)
	}
	stateM.Set("SPOOFED_HOSTNAME", name)
	stateM.Set("BOOT_ID", id)
	return bc
}

func restoreName() {
	orig, ok := stateM.Get("ORIG_HOSTNAME")
	if !ok || orig == "" {
		return
	}
	err := identity.SetName(orig)
	if err != nil && !errors.Is(err, identity.ErrNextBoot) {
		fmt.Println("The host name was not put back:", err)
		return
	}
	stateM.Delete("ORIG_HOSTNAME")
	stateM.Delete("SPOOFED_HOSTNAME")
	if err != nil {
		fmt.Printf("The host name is %s again after a restart.\n", orig)
		return
	}
	fmt.Printf("The host name is %s again.\n", orig)
}
