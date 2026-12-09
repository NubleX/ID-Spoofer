// Package secure creates directories that only the administrator can read.
// They hold VPN private keys, so file modes alone are not enough on Windows.
package secure

import (
	"os"
	"path/filepath"
)

// MkdirPrivate creates dir (and its parents) and restricts it to the
// administrator. Files created inside inherit the restriction.
//
// A directory that already exists is left as it is, because --state-dir may
// name a shared one such as /tmp. The exception is a directory called
// "idspoof": on Windows any user could have created it in advance to read what
// is put there later.
func MkdirPrivate(dir string) error {
	_, err := os.Stat(dir)
	fresh := os.IsNotExist(err)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if fresh || filepath.Base(dir) == "idspoof" {
		return restrict(dir)
	}
	return nil
}
