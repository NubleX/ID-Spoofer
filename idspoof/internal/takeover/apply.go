package takeover

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DefaultDir holds the manifest and the moved files. It is not under /var/log,
// where log cleaners delete things.
const DefaultDir = "/var/lib/idspoof/takeover"

// Change is one recorded, reversible step.
type Change struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	Path string `json:"path"`
	// Backup is the copy of a file that was moved away or rewritten.
	Backup string `json:"backup,omitempty"`
	// Enabled: the service was enabled before.
	Enabled bool `json:"enabled,omitempty"`
	// Keys are the settings removed from a network profile ("section.key").
	// Only these are stored, never the profile with its password.
	Keys map[string]string `json:"keys,omitempty"`
	// Live holds the kernel values before they were reset.
	Live map[string]string `json:"live,omitempty"`
}

// Store keeps the record of a takeover.
type Store struct {
	Dir string
	Sys System
	// PersonaActive tells Apply to leave live kernel values alone, because a
	// running persona owns them.
	PersonaActive bool
}

type manifest struct {
	Version int      `json:"version"`
	Changes []Change `json:"changes"`
}

func (st Store) manifestPath() string { return filepath.Join(st.Dir, "manifest.json") }

// Changes returns what has been taken over and not undone.
func (st Store) Changes() ([]Change, error) {
	b, err := os.ReadFile(st.manifestPath())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("reading %s: %w", st.manifestPath(), err)
	}
	return m.Changes, nil
}

func (st Store) save(c []Change) error {
	b, err := json.MarshalIndent(manifest{1, c}, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(st.manifestPath(), b, 0o600)
}

// writeFile replaces a file in one step, so a crash leaves the old or the new
// version and never half of one.
func writeFile(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".idspoof-tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// Result is the outcome for one finding.
type Result struct {
	Finding Finding
	Err     error
}

// Apply switches off the given findings. One failure does not stop the rest.
func (st Store) Apply(findings []Finding) ([]Result, error) {
	if err := os.MkdirAll(st.Dir, 0o700); err != nil {
		return nil, err
	}
	done, err := st.Changes()
	if err != nil {
		return nil, err
	}
	var out []Result
	for _, f := range findings {
		c, err := st.prepare(f)
		if err == nil {
			// Record before acting: a crash in between leaves an undo that
			// finds nothing to do, not a change nobody remembers.
			done = append(done, c)
			if err = st.save(done); err == nil {
				err = st.act(c)
			}
		}
		out = append(out, Result{f, err})
	}
	return out, nil
}

func (st Store) backup(p string) (string, error) {
	src := st.Sys.path(p)
	b, err := os.ReadFile(src)
	if err != nil {
		return "", err
	}
	fi, err := os.Stat(src)
	if err != nil {
		return "", err
	}
	dst := filepath.Join(st.Dir, "files", p)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return "", err
	}
	for i := 1; ; i++ { // never overwrite an earlier backup
		if _, err := os.Lstat(dst); os.IsNotExist(err) {
			break
		}
		dst = filepath.Join(st.Dir, "files", fmt.Sprintf("%s.%d", p, i))
	}
	return dst, writeFile(dst, b, fi.Mode().Perm())
}

func (st Store) prepare(f Finding) (Change, error) {
	c := Change{Kind: f.Kind, Name: f.Name, Path: f.Path}
	var err error
	switch f.Kind {
	case KindService:
		c.Enabled = st.Sys.unitEnabled(f.Name)
		c.Backup, err = st.backup(f.Path)
	case KindSysctl:
		c.Live = map[string]string{}
		body, _ := st.Sys.read(f.Path)
		for _, l := range strings.Split(body, "\n") {
			if k, _, hit := sysctlLine(l); hit && !st.PersonaActive {
				if v, err := st.Sys.Run("sysctl", "-n", k); err == nil {
					c.Live[k] = v
				}
			}
		}
		c.Backup, err = st.backup(f.Path)
	case KindBinary, KindDropin:
		c.Backup, err = st.backup(f.Path)
	case KindProfile:
		c.Keys = map[string]string{}
		body, ok := st.Sys.read(f.Path)
		if !ok {
			return c, fmt.Errorf("cannot read %s", f.Path)
		}
		keyfile(body, func(_ int, sec, k, v string) {
			if _, hit := profileKeys[sec][k]; hit {
				c.Keys[sec+"."+k] = v
			}
		})
	case KindHook, KindPackage:
	default:
		err = fmt.Errorf("unknown kind %q", f.Kind)
	}
	return c, err
}

func (st Store) act(c Change) error {
	s := st.Sys
	switch c.Kind {
	case KindService:
		if c.Enabled {
			if _, err := s.Run("systemctl", "disable", c.Name); err != nil {
				return fmt.Errorf("disabling %s: %w", c.Name, err)
			}
		}
		if err := os.Remove(s.path(c.Path)); err != nil {
			return err
		}
		s.Run("systemctl", "daemon-reload")
		return nil
	case KindSysctl:
		if err := st.stripSysctl(c); err != nil {
			return err
		}
		for k := range c.Live {
			if _, err := s.Run("sysctl", "-w", k+"="+tcpKeys[k]); err != nil {
				return fmt.Errorf("resetting %s: %w", k, err)
			}
		}
		return nil
	case KindBinary:
		return os.Remove(s.path(c.Path))
	case KindDropin:
		if err := os.Remove(s.path(c.Path)); err != nil {
			return err
		}
		s.Run("nmcli", "general", "reload", "conf")
		return nil
	case KindProfile:
		err := s.editProfile(c.Path, func(lines []string) []string {
			drop := map[int]bool{}
			keyfile(strings.Join(lines, "\n"), func(n int, sec, k, _ string) {
				if _, hit := profileKeys[sec][k]; hit {
					drop[n] = true
				}
			})
			var out []string
			for i, l := range lines {
				if !drop[i] {
					out = append(out, l)
				}
			}
			return out
		})
		if err == nil {
			// Reload reads the files again; it does not drop the connection.
			s.Run("nmcli", "connection", "reload")
		}
		return err
	case KindHook:
		return s.setHook(false)
	case KindPackage:
		if _, err := s.Run("apt-mark", "hold", c.Name); err != nil {
			return fmt.Errorf("holding %s: %w", c.Name, err)
		}
		return nil
	}
	return fmt.Errorf("unknown kind %q", c.Kind)
}

// stripSysctl removes the persona keys, and the whole file if nothing but
// comments would be left.
func (st Store) stripSysctl(c Change) error {
	p := st.Sys.path(c.Path)
	body, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	var keep []string
	other := false
	for _, l := range strings.Split(string(body), "\n") {
		if _, _, hit := sysctlLine(l); hit {
			continue
		}
		if t := strings.TrimSpace(l); t != "" && t[0] != '#' && t[0] != ';' {
			other = true
		}
		keep = append(keep, l)
	}
	if !other && c.Path != "/etc/sysctl.conf" {
		return os.Remove(p)
	}
	fi, err := os.Stat(p)
	if err != nil {
		return err
	}
	return writeFile(p, []byte(strings.Join(keep, "\n")), fi.Mode().Perm())
}

func (s System) editProfile(path string, fn func([]string) []string) error {
	p := s.path(path)
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	lines := fn(strings.Split(string(b), "\n"))
	// NetworkManager ignores profiles that others can read.
	return writeFile(p, []byte(strings.Join(lines, "\n")), 0o600)
}

func (s System) setHook(on bool) error {
	p := s.path(macHookConf)
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "ENABLE_ON_POST_UP_DOWN=") {
			lines[i] = fmt.Sprintf("ENABLE_ON_POST_UP_DOWN=%v", on)
		}
	}
	return writeFile(p, []byte(strings.Join(lines, "\n")), 0o644)
}

// UndoResult is the outcome of reverting one change.
type UndoResult struct {
	Change Change
	Err    error
}

// Undo reverts every recorded change, newest first. Changes that cannot be
// reverted stay recorded.
func (st Store) Undo() ([]UndoResult, error) {
	list, err := st.Changes()
	if err != nil {
		return nil, err
	}
	var out []UndoResult
	var left []Change
	for i := len(list) - 1; i >= 0; i-- {
		err := st.revert(list[i])
		if err != nil {
			left = append([]Change{list[i]}, left...)
		}
		out = append(out, UndoResult{list[i], err})
	}
	if len(left) > 0 {
		return out, st.save(left)
	}
	if len(list) == 0 {
		return out, nil
	}
	return out, os.RemoveAll(st.Dir)
}

// putBack restores a backed-up file. A file that something else has created
// there since is not overwritten, except where we rewrote it ourselves.
func (st Store) putBack(c Change, overwrite bool) error {
	b, err := os.ReadFile(c.Backup)
	if err != nil {
		return err
	}
	dst := st.Sys.path(c.Path)
	if cur, err := os.ReadFile(dst); err == nil {
		if string(cur) == string(b) {
			return nil
		}
		if !overwrite {
			return fmt.Errorf("%s exists again and differs; your backup is %s", c.Path, c.Backup)
		}
	}
	fi, err := os.Stat(c.Backup)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return writeFile(dst, b, fi.Mode().Perm())
}

func (st Store) revert(c Change) error {
	s := st.Sys
	switch c.Kind {
	case KindService:
		if err := st.putBack(c, false); err != nil {
			return err
		}
		s.Run("systemctl", "daemon-reload")
		if c.Enabled {
			if _, err := s.Run("systemctl", "enable", c.Name); err != nil {
				return fmt.Errorf("enabling %s: %w", c.Name, err)
			}
		}
		return nil
	case KindSysctl:
		if err := st.putBack(c, true); err != nil {
			return err
		}
		for k, v := range c.Live {
			if _, err := s.Run("sysctl", "-w", k+"="+v); err != nil {
				return fmt.Errorf("restoring %s: %w", k, err)
			}
		}
		return nil
	case KindBinary:
		return st.putBack(c, false)
	case KindDropin:
		if err := st.putBack(c, false); err != nil {
			return err
		}
		s.Run("nmcli", "general", "reload", "conf")
		return nil
	case KindProfile:
		if !s.exists(c.Path) {
			return nil // the network was deleted since; nothing to restore
		}
		err := s.editProfile(c.Path, func(lines []string) []string { return addKeys(lines, c.Keys) })
		if err == nil {
			s.Run("nmcli", "connection", "reload")
		}
		return err
	case KindHook:
		return s.setHook(true)
	case KindPackage:
		if _, err := s.Run("apt-mark", "unhold", c.Name); err != nil {
			return fmt.Errorf("releasing %s: %w", c.Name, err)
		}
		return nil
	}
	return fmt.Errorf("unknown kind %q", c.Kind)
}

// addKeys puts "section.key" settings back into a keyfile, keeping any value
// that has been set again since.
func addKeys(lines []string, keys map[string]string) []string {
	have := map[string]bool{}
	keyfile(strings.Join(lines, "\n"), func(_ int, sec, k, _ string) { have[sec+"."+k] = true })
	bySec := map[string][]string{}
	for full, v := range keys {
		sec, k, _ := strings.Cut(full, ".")
		if !have[full] {
			bySec[sec] = append(bySec[sec], k+"="+v)
		}
	}
	var out []string
	for _, l := range lines {
		out = append(out, l)
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			sec := normSection(t[1 : len(t)-1])
			out = append(out, bySec[sec]...)
			delete(bySec, sec)
		}
	}
	for sec, kv := range bySec {
		out = append(out, "", "["+sec+"]")
		out = append(out, kv...)
	}
	return out
}
