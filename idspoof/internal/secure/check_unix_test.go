//go:build !windows

package secure

import (
	"fmt"
	"os"
)

func checkPrivate(p string) error {
	fi, err := os.Stat(p)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("mode %v lets others in", fi.Mode())
	}
	return nil
}
