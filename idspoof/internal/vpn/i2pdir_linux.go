package vpn

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
)

// The i2pd package confines the program with AppArmor to its own folder, or to
// ~/.i2pd for an ordinary user, so its files go there.

const i2pdHome = "/var/lib/i2pd"

// i2pPlace returns the folder and the account for i2pd, or "" for neither.
func i2pPlace() (dir, account string) {
	if os.Geteuid() != 0 {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, ".i2pd", "idspoof"), ""
		}
		return "", ""
	}
	if _, err := os.Stat(i2pdHome); err != nil {
		return "", ""
	}
	if _, err := user.Lookup("i2pd"); err != nil {
		return "", ""
	}
	return filepath.Join(i2pdHome, "idspoof"), "i2pd"
}

// The lists of peers and names stay, which make the next start faster and spare the
// public start servers. The router's identity does not: it would link the
// networks this machine was on.
const i2pForget = `rm -rf router.info router.keys ntcp2.keys ssu2.keys destinations tags i2pd.log i2pd.pid i2pd.conf`

// asAccount runs a script as the account that owns the folder, never as root:
// that account could have put links there.
func asAccount(account, script, dir, in string) error {
	cmd := exec.Command("/bin/sh", "-c", "umask 077; "+script, "sh", dir)
	cmd.Stdin = strings.NewReader(in)
	cmd.Dir = "/"
	if err := confine(cmd, account); err != nil {
		return err
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("preparing %s: %s", dir, firstLine(string(out)+" "+err.Error()))
	}
	return nil
}

// i2pPidFile returns the only place where a confined i2pd of the system may
// lock its PID file, or "" for the default.
func i2pPidFile(account string) (string, error) {
	if account == "" {
		return "", nil
	}
	u, err := user.Lookup(account)
	if err != nil {
		return "", err
	}
	uid, gid, err := ids(u)
	if err != nil {
		return "", err
	}
	const dir = "/run/i2pd"
	if err := os.Mkdir(dir, 0o755); err != nil && !os.IsExist(err) {
		return "", err
	}
	return filepath.Join(dir, "i2pd.pid"), os.Lchown(dir, uid, gid)
}

// i2pFiles writes the configuration and returns what to do at the end.
func i2pFiles(conf string) (dir, account string, done func(), err error) {
	dir, account = i2pPlace()
	if dir == "" {
		return "", "", nil, nil
	}
	if err := asAccount(account, `mkdir -p "$1" && cd "$1" && `+i2pForget+` && cat >i2pd.conf`, dir, conf); err != nil {
		return "", "", nil, err
	}
	return dir, account, func() { asAccount(account, `cd "$1" && `+i2pForget, dir, "") }, nil
}
