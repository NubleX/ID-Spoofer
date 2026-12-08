package identity

import (
	"fmt"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var setComputerName = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetComputerNameExW")

// Current returns the name the machine has.
func Current() string {
	n, _ := os.Hostname()
	return n
}

// SetName records the new name. Windows uses it after the next restart.
func SetName(name string) error {
	// Rename-Computer refuses the name in use, so it cannot take back a change
	// that still waits for a restart.
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	ok, _, err := setComputerName.Call(windows.ComputerNamePhysicalDnsHostname, uintptr(unsafe.Pointer(n)))
	if ok == 0 {
		return fmt.Errorf("renaming the computer: %w", err)
	}
	return ErrNextBoot
}

// BootID changes with every boot.
func BootID() string {
	boot := time.Now().Add(-windows.DurationSinceBoot())
	return boot.Round(time.Minute).UTC().Format(time.RFC3339)
}
