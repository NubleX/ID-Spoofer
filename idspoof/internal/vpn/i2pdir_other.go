//go:build !linux

package vpn

func i2pPidFile(string) (string, error) { return "", nil }

// i2pFiles has no special place outside Linux.
func i2pFiles(string) (dir, account string, done func(), err error) { return "", "", nil, nil }
