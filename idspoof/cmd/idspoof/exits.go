package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/config"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/exitnode"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/profile"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/secure"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/vpn"
)

// knownExit is an exit installed with `exit deploy`, so that it can be
// started, moved and removed by name.
type knownExit struct {
	Name    string `yaml:"name"`
	Target  string `yaml:"target"` // [user@]host
	SSHPort int    `yaml:"ssh_port,omitempty"`
	Kernel  bool   `yaml:"kernel,omitempty"` // passes packets on unchanged
}

func (k knownExit) valid() bool {
	_, _, err := splitTarget(k.Target)
	return err == nil && profile.ValidName(k.Name) && k.SSHPort >= 0 && k.SSHPort < 65536
}

func readExits(dir string) []knownExit {
	raw, err := os.ReadFile(filepath.Join(dir, "exits.yaml"))
	if err != nil {
		return nil
	}
	var all, out []knownExit
	yaml.Unmarshal(raw, &all)
	for _, k := range all {
		if k.valid() {
			out = append(out, k)
		}
	}
	return out
}

func writeExits(list []knownExit) error {
	b, err := yaml.Marshal(list)
	if err != nil {
		return err
	}
	path := filepath.Join(cfg.StateDir, "exits.yaml")
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

func forgetExit(name string) error {
	var keep []knownExit
	for _, k := range readExits(cfg.StateDir) {
		if k.Name != name {
			keep = append(keep, k)
		}
	}
	return writeExits(keep)
}

func rememberExit(k knownExit) error {
	if err := forgetExit(k.Name); err != nil {
		return err
	}
	return writeExits(append(readExits(cfg.StateDir), k))
}

// resolveExit accepts the name of an installed exit or an SSH login.
func resolveExit(arg string) (name string, r sshRemote, err error) {
	for _, k := range readExits(cfg.StateDir) {
		if k.Name == arg || k.Target == arg && (exitOpts.name == "" || exitOpts.name == k.Name) {
			port := k.SSHPort
			if exitOpts.sshPort != 0 {
				port = exitOpts.sshPort
			}
			return k.Name, sshRemote{host: k.Target, port: port}, nil
		}
	}
	_, host, err := splitTarget(arg)
	return deployName(host), sshRemote{host: arg, port: exitOpts.sshPort}, err
}

func init() {
	list := &cobra.Command{Use: "list", Short: "List the exits you installed and whether they run", Args: cobra.NoArgs, SilenceUsage: true, RunE: func(*cobra.Command, []string) error {
		all := readExits(cfg.StateDir)
		if len(all) == 0 {
			fmt.Println("No exit installed yet. Use: idspoof exit deploy user@host")
			return nil
		}
		for _, k := range all {
			fmt.Printf("  %-20s %-28s %s\n", k.Name, k.Target, exitState(k, false))
		}
		return nil
	}}
	start := &cobra.Command{Use: "start <name>", Short: "Run an installed exit again", Args: cobra.ExactArgs(1), SilenceUsage: true, RunE: func(_ *cobra.Command, a []string) error {
		name, r, err := resolveExit(a[0])
		if err != nil {
			return err
		}
		t, err := exitnode.Probe(r)
		if err != nil {
			return err
		}
		if err := exitnode.Start(r, t); err != nil {
			return err
		}
		logger.Info("exit started", "name", name)
		fmt.Printf("%s runs.\n", name)
		return nil
	}}
	move := &cobra.Command{Use: "move <name> <new address>", Short: "Tell idspoof that an exit has a new address", Args: cobra.ExactArgs(2), SilenceUsage: true, RunE: func(_ *cobra.Command, a []string) error {
		return moveExit(a[0], a[1])
	}}
	for _, c := range []*cobra.Command{start, move} {
		c.Flags().IntVarP(&exitOpts.sshPort, "ssh-port", "p", 0, "SSH port, if it changed")
	}
	adopt := &cobra.Command{Use: "adopt", Short: "Bring over the profiles and exits you made without sudo", Args: cobra.NoArgs, SilenceUsage: true, RunE: func(*cobra.Command, []string) error {
		src := callerState()
		if src == "" {
			return errors.New("run this with sudo: it copies your own profiles to the system's")
		}
		n, err := adoptFrom(src)
		if err == nil {
			fmt.Printf("Brought over %s.\n", strings.Join(n, ", "))
		}
		return err
	}}
	exitCmd.AddCommand(list, start, move, adopt)
}

// exitSilent begins the state of an exit that could not be asked.
const exitSilent = "no answer: "

// exitState asks an exit how it is. Silent never stops to ask for a password.
func exitState(k knownExit, silent bool) string {
	r := sshRemote{host: k.Target, port: k.SSHPort, silent: silent}
	t, err := exitnode.Probe(r)
	if err != nil {
		return exitSilent + err.Error()
	}
	st, err := exitnode.State(r, t)
	if err != nil {
		return exitSilent + err.Error()
	}
	return st
}

// moveExit puts a new address into everything that names the exit. Its keys
// stay, so another machine at that address cannot pass for it.
func moveExit(name, addr string) error {
	if _, _, err := splitTarget(addr); err != nil || strings.Contains(addr, "@") {
		return fmt.Errorf("%q is not an address", addr)
	}
	store, err := profileStore()
	if err != nil {
		return err
	}
	saved, err := store.List()
	if err != nil {
		return err
	}
	for _, k := range readExits(cfg.StateDir) {
		if k.Name != name {
			continue
		}
		for _, p := range saved {
			raw, err := os.ReadFile(p.ConfigPath)
			if err != nil {
				return err
			}
			body := string(raw)
			switch p.Name {
			case name:
				body = setEndpointHost(body, addr)
			case name + "-ssh":
				if body, err = moveSSH(body, addr); err != nil {
					return err
				}
			default:
				continue
			}
			if _, err := store.Save(p, body); err != nil {
				return err
			}
		}
		user, _, ok := strings.Cut(k.Target, "@")
		k.Target = addr
		if ok {
			k.Target = user + "@" + addr
		}
		if exitOpts.sshPort != 0 {
			k.SSHPort = exitOpts.sshPort
		}
		if err := rememberExit(k); err != nil {
			return err
		}
		logger.Info("exit moved", "name", name)
		fmt.Printf("%s is at %s now.\n", name, addr)
		return nil
	}
	return fmt.Errorf("no exit called %q; see `idspoof exit list`", name)
}

var endpointRe = regexp.MustCompile(`(?mi)^(\s*Endpoint\s*=\s*)\S+:(\d+)\s*$`)

func setEndpointHost(conf, host string) string {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return endpointRe.ReplaceAllString(conf, "${1}"+host+":${2}")
}

// moveSSH changes the host of an SSH profile and of its own list of host keys.
func moveSSH(body, addr string) (string, error) {
	var c vpn.SSHConf
	if err := yaml.Unmarshal([]byte(body), &c); err != nil {
		return "", err
	}
	c.Host = addr
	if exitOpts.sshPort != 0 {
		c.Port = exitOpts.sshPort
	}
	if c.KnownHosts != "" {
		raw, err := os.ReadFile(c.KnownHosts)
		if err != nil {
			return "", err
		}
		label := addr
		if c.Port != 0 && c.Port != 22 {
			label = fmt.Sprintf("[%s]:%d", addr, c.Port)
		}
		var out strings.Builder
		for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if _, key, ok := strings.Cut(l, " "); ok {
				out.WriteString(label + " " + key + "\n")
			}
		}
		if err := os.WriteFile(c.KnownHosts, []byte(out.String()), 0o600); err != nil {
			return "", err
		}
	}
	b, err := yaml.Marshal(c)
	return string(b), err
}

// ── Profiles made without sudo ──────────────────────────────────────────────

// callerState is where the person behind sudo keeps their own profiles.
func callerState() string {
	if h := callerHomeDir(); h != "" {
		return filepath.Join(h, ".config", "idspoof")
	}
	return ""
}

// adoptable lists profiles in src that the running store does not have.
func adoptable(src string) []profile.Profile {
	if src == "" || src == cfg.StateDir {
		return nil
	}
	if _, err := os.Stat(filepath.Join(src, "profiles")); err != nil {
		return nil
	}
	theirs, err := profile.NewStore(filepath.Join(src, "profiles"))
	if err != nil {
		return nil
	}
	ours, err := profileStore()
	if err != nil {
		return nil
	}
	have := map[string]bool{}
	mine, _ := ours.List()
	for _, p := range mine {
		have[p.Name] = true
	}
	var out []profile.Profile
	list, _ := theirs.List()
	for _, p := range list {
		if !have[p.Name] {
			out = append(out, p)
		}
	}
	return out
}

// small reads an ordinary file of a sensible size.
func small(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > profile.MaxBody {
		return nil, fmt.Errorf("%s is not an ordinary small file", path)
	}
	return os.ReadFile(path)
}

func adoptFrom(src string) (names []string, err error) {
	list := adoptable(src)
	if len(list) == 0 {
		return nil, errors.New("there is nothing to bring over")
	}
	store, err := profileStore()
	if err != nil {
		return nil, err
	}
	keys := filepath.Join(cfg.StateDir, "keys")
	for _, p := range list {
		raw, err := small(p.ConfigPath)
		if err != nil {
			return names, err
		}
		body := string(raw)
		if p.Tunnel == "ssh" {
			var c vpn.SSHConf
			if err := yaml.Unmarshal(raw, &c); err != nil {
				return names, err
			}
			if filepath.Dir(c.Identity) == filepath.Join(src, "keys") {
				if err := secure.MkdirPrivate(keys); err != nil {
					return names, err
				}
				to := filepath.Join(keys, p.Name)
				for _, e := range []string{"", ".pub", ".hosts"} {
					b, err := small(c.Identity + e)
					if err != nil {
						return names, err
					}
					if err := os.WriteFile(to+e, b, 0o600); err != nil {
						return names, err
					}
				}
				c.Identity, c.KnownHosts = to, to+".hosts"
				b, err := yaml.Marshal(c)
				if err != nil {
					return names, err
				}
				body = string(b)
			}
		}
		if _, err := store.Save(p, body); err != nil {
			return names, fmt.Errorf("%s: %w", p.Name, err)
		}
		names = append(names, p.Name)
	}
	for _, k := range readExits(src) {
		for _, n := range names {
			if n == k.Name {
				if err := rememberExit(k); err != nil {
					return names, err
				}
			}
		}
	}
	return names, nil
}

// ── The program for another kind of machine ─────────────────────────────────

func buildPath(dir, goos, arch string) string {
	v := strings.Map(func(r rune) rune {
		if r == '.' || r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' {
			return r
		}
		return -1
	}, config.Version)
	return filepath.Join(dir, "builds", fmt.Sprintf("idspoof-%s-%s-%s", v, goos, arch))
}

// keepBuild saves a program given by hand, so it is needed only once.
func keepBuild(from, goos, arch string) {
	to := buildPath(cfg.StateDir, goos, arch)
	b, err := os.ReadFile(from)
	if err != nil || secure.MkdirPrivate(filepath.Dir(to)) != nil {
		return
	}
	os.WriteFile(to, b, 0o700)
}

var releaseRe = regexp.MustCompile(`^v?(\d+\.\d+\.\d+)$`)

// findBuild returns the program for a machine: this one, one that was used
// before, or the release file of the same version.
func findBuild(goos, arch string, say func(string)) (string, error) {
	if goos == runtime.GOOS && arch == runtime.GOARCH {
		return os.Executable()
	}
	dirs := []string{cfg.StateDir}
	if c := callerState(); c != "" {
		dirs = append(dirs, c)
	}
	for _, d := range dirs {
		if p := buildPath(d, goos, arch); fileExists(p) {
			return p, nil
		}
	}
	m := releaseRe.FindStringSubmatch(config.Version)
	if m == nil {
		return "", fmt.Errorf("the other machine needs the %s/%s build of idspoof, and this is not a released version to download it for; pass it with --binary", goos, arch)
	}
	say("downloading the " + goos + "/" + arch + " build of this version")
	base := "https://github.com/NubleX/ID-Spoofer/releases/download/v" + m[1] + "/"
	to := buildPath(cfg.StateDir, goos, arch)
	if err := secure.MkdirPrivate(filepath.Dir(to)); err != nil {
		return "", err
	}
	if err := fetchBuild(http.DefaultClient, base, fmt.Sprintf("idspoof_%s_%s_%s.tar.gz", m[1], goos, arch), to); err != nil {
		return "", fmt.Errorf("downloading the build for the other machine: %w", err)
	}
	return to, nil
}

func fileExists(p string) bool { fi, err := os.Stat(p); return err == nil && fi.Mode().IsRegular() }

// fetchBuild downloads an archive, compares it with checksums.txt of the same
// release and unpacks the program.
func fetchBuild(c *http.Client, base, name, to string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	get := func(file string, limit int64) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+file, nil)
		if err != nil {
			return nil, err
		}
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("%s: %s", file, resp.Status)
		}
		return io.ReadAll(io.LimitReader(resp.Body, limit))
	}
	sums, err := get("checksums.txt", 1<<20)
	if err != nil {
		return err
	}
	want := ""
	for _, l := range strings.Split(string(sums), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[1] == name {
			want = f[0]
		}
	}
	if want == "" {
		return fmt.Errorf("the release has no %s", name)
	}
	ar, err := get(name, 100<<20)
	if err != nil {
		return err
	}
	if got := sha256.Sum256(ar); hex.EncodeToString(got[:]) != want {
		return errors.New("the checksum does not match")
	}
	gz, err := gzip.NewReader(strings.NewReader(string(ar)))
	if err != nil {
		return err
	}
	for tr := tar.NewReader(gz); ; {
		h, err := tr.Next()
		if err != nil {
			return errors.New("the archive holds no program")
		}
		if h.Typeflag != tar.TypeReg || filepath.Base(h.Name) != "idspoof" {
			continue
		}
		f, err := os.OpenFile(to+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, io.LimitReader(tr, 200<<20))
		if err := errors.Join(err, f.Close()); err != nil {
			return err
		}
		return os.Rename(to+".tmp", to)
	}
}
