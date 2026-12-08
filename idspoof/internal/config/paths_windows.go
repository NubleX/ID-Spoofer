package config

import (
	"os"
	"path/filepath"
)

func programData() string {
	if d := os.Getenv("ProgramData"); d != "" {
		return filepath.Join(d, "idspoof")
	}
	return `C:\ProgramData\idspoof`
}

// DefaultStateDir is the default location for state persistence.
var DefaultStateDir = programData()

// DefaultBootPath is where the boot profile lives.
var DefaultBootPath = filepath.Join(programData(), "boot.yaml")
