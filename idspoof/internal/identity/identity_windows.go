package identity

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// Current returns the name the machine has.
func Current() string {
	n, _ := os.Hostname()
	return n
}

// SetName records the new name. Windows uses it after the next restart.
func SetName(name string) error {
	// name has been checked: letters, digits and dashes only.
	out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", "Rename-Computer -NewName '"+name+"' -Force -ErrorAction Stop -WarningAction SilentlyContinue").CombinedOutput()
	if err != nil {
		return fmt.Errorf("renaming the computer: %s", strings.TrimSpace(string(out)))
	}
	return ErrNextBoot
}

// BootID changes with every boot.
func BootID() string {
	boot := time.Now().Add(-windows.DurationSinceBoot())
	return boot.Round(time.Minute).UTC().Format(time.RFC3339)
}
