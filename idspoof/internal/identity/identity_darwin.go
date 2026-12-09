package identity

import (
	"os/exec"
	"strings"
)

// Current returns the name the machine has.
func Current() string {
	if out, err := exec.Command("scutil", "--get", "ComputerName").Output(); err == nil {
		return strings.TrimSpace(string(out))
	}
	out, _ := exec.Command("hostname").Output()
	return strings.TrimSpace(string(out))
}

// SetName changes the three names macOS keeps. They stay until changed back.
func SetName(name string) error {
	for _, k := range []string{"HostName", "LocalHostName", "ComputerName"} {
		if err := exec.Command("scutil", "--set", k, name).Run(); err != nil {
			return err
		}
	}
	return nil
}

// BootID changes with every boot.
func BootID() string {
	out, _ := exec.Command("sysctl", "-n", "kern.bootsessionuuid").Output()
	return strings.TrimSpace(string(out))
}
