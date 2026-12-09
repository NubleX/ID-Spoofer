//go:build !windows

package vpn

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// ServiceUser is the account that external programs run as. The package
// creates it; nobody is the fallback when ID-Spoofer runs from a plain binary.
const ServiceUser = "_idspoof"

// account returns the identity a child gets when we are root.
func account(name string) (*user.User, error) {
	if name != "" {
		return user.Lookup(name)
	}
	if u, err := user.Lookup(ServiceUser); err == nil {
		return u, nil
	}
	return user.Lookup("nobody")
}

func ids(u *user.User) (uid, gid int, err error) {
	if uid, err = strconv.Atoi(u.Uid); err != nil {
		return
	}
	gid, err = strconv.Atoi(u.Gid)
	return
}

func confine(cmd *exec.Cmd, name string) error {
	attr := &syscall.SysProcAttr{Setpgid: true}
	if os.Geteuid() == 0 {
		u, err := account(name)
		if err != nil {
			return err
		}
		uid, gid, err := ids(u)
		if err != nil {
			return err
		}
		if uid == 0 {
			return fmt.Errorf("refusing to run %s as root", filepath.Base(cmd.Path))
		}
		attr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	}
	dieWithParent(attr)
	cmd.SysProcAttr = attr
	return nil
}

func adopt(*exec.Cmd) {}

func terminate(p *os.Process) { p.Signal(syscall.SIGTERM) }

// workDir makes a private directory the child's account can use.
func workDir(base, kind, userName string) (string, error) {
	if os.Geteuid() != 0 {
		return os.MkdirTemp(base, kind+"-")
	}
	// The state directory is closed to everyone but root, so the child's
	// files live elsewhere.
	if err := os.MkdirAll("/var/lib/idspoof-net", 0o711); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("/var/lib/idspoof-net", kind+"-")
	if err != nil {
		return "", err
	}
	u, err := account(userName)
	if err == nil {
		var uid, gid int
		if uid, gid, err = ids(u); err == nil {
			err = os.Chown(dir, uid, gid)
		}
	}
	if err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// keepDir returns a private directory that stays between sessions.
func keepDir(base, kind, userName string) (string, error) {
	if os.Geteuid() != 0 {
		dir := filepath.Join(base, kind)
		return dir, os.MkdirAll(dir, 0o700)
	}
	const parent = "/var/lib/idspoof-net" // root's: nobody else can put links here
	if err := os.MkdirAll(parent, 0o711); err != nil {
		return "", err
	}
	u, err := account(userName)
	if err != nil {
		return "", err
	}
	uid, gid, err := ids(u)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(parent, kind)
	if fi, err := os.Lstat(dir); err == nil && int(fi.Sys().(*syscall.Stat_t).Uid) != uid {
		// The service account was created since the last session.
		if err := os.RemoveAll(dir); err != nil {
			return "", err
		}
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		if os.IsExist(err) {
			return dir, nil
		}
		return "", err
	}
	return dir, os.Lchown(dir, uid, gid)
}

// handOver writes a file only the child's account can read.
func handOver(dir, name, body string) (string, error) {
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		return "", err
	}
	if os.Geteuid() == 0 {
		fi, err := os.Stat(dir)
		if err != nil {
			return "", err
		}
		st := fi.Sys().(*syscall.Stat_t)
		if err := os.Chown(p, int(st.Uid), int(st.Gid)); err != nil {
			return "", err
		}
	}
	return p, nil
}

func lookupHome(name string) string {
	if u, err := user.Lookup(name); err == nil {
		return u.HomeDir
	}
	return ""
}
