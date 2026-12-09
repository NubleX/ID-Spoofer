//go:build !windows

package vpn

import "errors"

// SetDNSRule exists on Windows only.
func SetDNSRule(bool) error { return errors.New("only on Windows") }
