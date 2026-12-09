// Package identity gives the machine a new name, and a new MAC address per
// network card, once per boot and before the network comes up.
//
// On Linux everything lives in memory: the kernel's host name, a file in /run
// mounted over /etc/hostname, and a NetworkManager setting in /run. A crash, a
// reboot or removing ID-Spoofer therefore always leads back to the original.
// The one exception is a marked line in /etc/hosts, without which sudo would
// complain about a name it cannot resolve.
package identity

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// ErrNextBoot means that the change was recorded and shows after a restart.
var ErrNextBoot = errors.New("takes effect after the next restart")

const hostsMark = "# idspoof"

// hostsWith returns the contents of a hosts file with name on our line, or
// without our line when name is empty. Every other line stays as it is.
func hostsWith(body, name string) string {
	var out []string
	for _, l := range strings.Split(strings.TrimRight(body, "\n"), "\n") {
		if !strings.HasSuffix(strings.TrimSpace(l), hostsMark) {
			out = append(out, l)
		}
	}
	if name != "" {
		out = append(out, "127.0.1.1\t"+name+"\t"+hostsMark)
	}
	return strings.Join(out, "\n") + "\n"
}

// Names keeps the last names this machine had, newest first.
func Names(saved, add string) string {
	list := []string{add}
	for _, n := range strings.Split(saved, ",") {
		if n != "" && n != add && len(list) < 10 {
			list = append(list, n)
		}
	}
	return strings.Join(list, ",")
}

// Programs built on Chromium mark their profile as in use with a link that
// holds the host name. After a crash and a new name they take the old mark for
// another computer's and refuse to start.

// ClearLocks removes such marks below a home directory when they carry one of
// this machine's earlier names. It runs at boot, when no program can be using
// them, and as the owner of the directory.
func ClearLocks(home string, names []string) (removed []string) {
	was := map[string]bool{}
	for _, n := range names {
		was[n] = n != ""
	}
	for _, dir := range []string{".config", ".var/app", "snap"} {
		root := filepath.Join(home, dir)
		filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return filepath.SkipDir
			}
			rel, _ := filepath.Rel(root, p)
			if d.IsDir() && strings.Count(rel, string(filepath.Separator)) >= 4 {
				return filepath.SkipDir
			}
			if d.Name() != "SingletonLock" || d.Type()&os.ModeSymlink == 0 {
				return nil
			}
			to, err := os.Readlink(p) // host-pid, and the host may hold dashes
			if err != nil {
				return nil
			}
			if i := strings.LastIndexByte(to, '-'); i > 0 && was[to[:i]] && os.Remove(p) == nil {
				removed = append(removed, p)
			}
			return nil
		})
	}
	return removed
}
