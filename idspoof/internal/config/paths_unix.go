//go:build !windows

package config

// DefaultStateDir is the default location for state persistence.
var DefaultStateDir = "/var/log/idspoof"

// DefaultBootPath is where the boot profile lives.
var DefaultBootPath = "/etc/idspoof/boot.yaml"
