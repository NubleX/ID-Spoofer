package identity

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// LocksArg is the hidden command that runs ClearLocks as another account.
const LocksArg = "__clear-locks"

// System is the machine. Tests use a folder and fake functions.
type System struct {
	Root        string
	Run         func(name string, args ...string) (string, error)
	SetHostname func(string) error
	Bind        func(from, to string) error
	Unbind      func(at string) error
}

// Host is this machine.
func Host() System {
	return System{
		Run: func(name string, args ...string) (string, error) {
			out, err := exec.Command(name, args...).Output()
			return strings.TrimSpace(string(out)), err
		},
		SetHostname: func(n string) error { return unix.Sethostname([]byte(n)) },
		Bind:        func(from, to string) error { return unix.Mount(from, to, "", unix.MS_BIND, "") },
		Unbind:      func(at string) error { return unix.Unmount(at, unix.MNT_DETACH) },
	}
}

func (s System) path(p string) string { return filepath.Join(s.Root, p) }

// BootID changes with every boot.
func (s System) BootID() string {
	b, _ := os.ReadFile(s.path("/proc/sys/kernel/random/boot_id"))
	return strings.TrimSpace(string(b))
}

// Early reports whether the network has not been started yet. Later the name
// must stay: a desktop session loses its access when it changes.
func (s System) Early() bool {
	out, _ := s.Run("systemctl", "is-active", "network.target")
	return out == "inactive"
}

// NetworkManager reports whether NetworkManager runs this machine's network.
// At boot it has not started yet, so being enabled counts.
func (s System) NetworkManager() bool {
	if out, _ := s.Run("systemctl", "is-active", "NetworkManager.service"); out == "active" {
		return true
	}
	out, _ := s.Run("systemctl", "is-enabled", "NetworkManager.service")
	return strings.HasPrefix(out, "enabled") || out == "alias"
}

// Original returns the machine's own name, also while ours is in place.
func (s System) Original() string {
	s.Unbind(s.path("/etc/hostname")) // fails when nothing is mounted
	b, _ := os.ReadFile(s.path("/etc/hostname"))
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && l[0] != '#' {
			return l
		}
	}
	return ""
}

// SetName gives the machine a name until the next boot and returns its own.
func (s System) SetName(name string) (original string, err error) {
	original = s.Original()
	dir := s.path("/run/idspoof")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return original, err
	}
	// sudo must be able to resolve the new name before it is in use.
	hosts := s.path("/etc/hosts")
	body, err := os.ReadFile(hosts)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return original, err
	}
	if err := replace(hosts, hostsWith(string(body), name)); err != nil {
		return original, fmt.Errorf("adding the name to /etc/hosts: %w", err)
	}
	if err := s.SetHostname(name); err != nil {
		return original, fmt.Errorf("setting the host name: %w", err)
	}
	// NetworkManager announces the name in this file to the DHCP server.
	if original == "" {
		return original, nil // there is no file to cover, so nothing to leak
	}
	f := filepath.Join(dir, "hostname")
	if err := os.WriteFile(f, []byte(name+"\n"), 0o644); err != nil {
		return original, err
	}
	if err := s.Bind(f, s.path("/etc/hostname")); err != nil {
		return original, fmt.Errorf("covering /etc/hostname: %w", err)
	}
	return original, nil
}

// Forget removes our line from /etc/hosts. The rest goes with a reboot.
func (s System) Forget() error {
	hosts := s.path("/etc/hosts")
	body, err := os.ReadFile(hosts)
	if err != nil || !strings.Contains(string(body), hostsMark) {
		return nil
	}
	return replace(hosts, hostsWith(string(body), ""))
}

// replace writes a file in one step and keeps its mode and owner. A file that
// cannot be replaced, because it is itself a mount, is written in place.
func replace(path, body string) error {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	mode := os.FileMode(0o644)
	uid, gid := 0, 0
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
		st := fi.Sys().(*syscall.Stat_t)
		uid, gid = int(st.Uid), int(st.Gid)
	}
	tmp := path + ".idspoof-tmp"
	if err := os.WriteFile(tmp, []byte(body), mode); err != nil {
		return os.WriteFile(path, []byte(body), mode)
	}
	if os.Geteuid() == 0 {
		os.Chown(tmp, uid, gid)
	}
	os.Chmod(tmp, mode)
	if f, err := os.Open(tmp); err == nil {
		f.Sync()
		f.Close()
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return os.WriteFile(path, []byte(body), mode)
	}
	return nil
}

// ClearLocksForUsers runs ClearLocks for every person with a home directory,
// each as themselves.
func (s System) ClearLocksForUsers(names []string, logf func(string, ...any)) {
	self, err := os.Executable()
	if err != nil {
		return
	}
	b, err := os.ReadFile(s.path("/etc/passwd"))
	if err != nil {
		return
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 7 {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil || uid < 1000 || uid >= 60000 {
			continue
		}
		gid, err := strconv.Atoi(f[3])
		if fi, e := os.Stat(f[5]); err != nil || e != nil || !fi.IsDir() {
			continue
		}
		if _, err := user.LookupId(f[2]); err != nil {
			continue
		}
		cmd := exec.Command(self, append([]string{LocksArg, f[5]}, names...)...)
		cmd.Dir = "/"
		cmd.Env = []string{"HOME=" + f[5], "PATH=/usr/bin:/bin"}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
		if out, err := cmd.Output(); err == nil && len(out) > 0 {
			logf("removed stale program locks", "user", f[0], "count", strings.Count(string(out), "\n"))
		}
	}
}
