package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/exitnode"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/profile"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/secure"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/ui"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/vpn"
)

var exitCmd = &cobra.Command{
	Use:         "exit",
	Short:       "Use a machine of yours as the way to the internet",
	Annotations: rootless,
	Long: `An exit is a machine whose internet connection your other machines use through
WireGuard. It runs on Linux, macOS, Windows and Android (Termux), needs no root
and changes nothing on the machine it runs on.

From your laptop, over SSH:
  idspoof exit deploy user@server       install an exit and save a profile for it
  idspoof exit list                     the exits you installed, and whether they run
  idspoof exit start server             run one again, for example after it restarted
  idspoof exit move phone 192.168.1.50  its address changed
  idspoof exit remove server            uninstall it again

On the exit itself:
  idspoof exit init --endpoint my.server.example:51820
  idspoof exit add-peer phone           print a WireGuard config for a client
  idspoof exit run`,
}

var exitOpts struct {
	endpoint, publicKey, binary, name, client string
	port, sshPort                             int
	replace, noFallback, kernel               bool
}

func init() {
	ini := &cobra.Command{Use: "init", Short: "Make this machine an exit", Args: cobra.NoArgs, SilenceUsage: true, RunE: func(*cobra.Command, []string) error {
		c, err := exitnode.Init(cfg.StateDir, exitOpts.endpoint, exitOpts.kernel)
		if err != nil {
			return err
		}
		pub, err := c.PublicKey()
		if err != nil {
			return err
		}
		fmt.Printf("Exit ready: %s, key %s\nUDP port %d must be reachable from outside.\n", c.Endpoint, pub, c.Port)
		return nil
	}}
	ini.Flags().StringVar(&exitOpts.endpoint, "endpoint", "", "Address clients use: host or host:port")
	ini.MarkFlagRequired("endpoint")

	add := &cobra.Command{Use: "add-peer <name>", Short: "Allow a client and print its WireGuard config", Args: cobra.ExactArgs(1), SilenceUsage: true, RunE: runAddPeer}
	add.Flags().StringVar(&exitOpts.publicKey, "public-key", "", "Use this key instead of making one")
	add.Flags().BoolVar(&exitOpts.replace, "replace", false, "Replace a client of the same name")
	rmp := &cobra.Command{Use: "remove-peer <name>", Short: "Shut a client out", Args: cobra.ExactArgs(1), SilenceUsage: true, RunE: func(_ *cobra.Command, a []string) error {
		c, err := exitnode.Load(cfg.StateDir)
		if err != nil {
			return err
		}
		if err := c.RemovePeer(a[0]); err != nil {
			return err
		}
		return c.Save(cfg.StateDir)
	}}
	peers := &cobra.Command{Use: "peers", Short: "List the clients", Args: cobra.NoArgs, SilenceUsage: true, RunE: func(*cobra.Command, []string) error {
		c, err := exitnode.Load(cfg.StateDir)
		if err != nil {
			return err
		}
		for _, p := range c.Peers {
			fmt.Printf("  %-24s %-14s %s\n", p.Name, p.Address, p.PublicKey)
		}
		return nil
	}}
	run := &cobra.Command{Use: "run", Short: "Serve clients until stopped", Args: cobra.NoArgs, SilenceUsage: true, RunE: runExit}

	dep := &cobra.Command{Use: "deploy <[user@]host>", Short: "Install an exit on another machine over SSH and save a profile for it", Args: cobra.ExactArgs(1), SilenceUsage: true, RunE: runDeploy}
	dep.Flags().StringVar(&exitOpts.endpoint, "endpoint", "", "Address clients use, if it differs from the SSH host")
	dep.Flags().IntVar(&exitOpts.port, "port", exitnode.DefaultPort, "UDP port of the exit")
	dep.Flags().StringVar(&exitOpts.binary, "binary", "", "idspoof program for the other machine, if its system differs from this one")
	dep.Flags().StringVar(&exitOpts.name, "name", "", "Name of the saved profile (default: the host)")
	dep.Flags().StringVar(&exitOpts.client, "client", "", "Name of this machine on the exit (default: laptop)")
	dep.Flags().BoolVar(&exitOpts.noFallback, "no-ssh-fallback", false, "Do not add a key for the SSH fallback profile")
	for _, c := range []*cobra.Command{ini, dep} {
		c.Flags().BoolVar(&exitOpts.kernel, "kernel", false, "Forward packets unchanged, so a persona reaches the destination (Linux exit with root)")
	}
	rem := &cobra.Command{Use: "remove <name or [user@]host>", Short: "Uninstall an exit installed with deploy", Args: cobra.ExactArgs(1), SilenceUsage: true, RunE: runRemove}
	for _, c := range []*cobra.Command{dep, rem} {
		c.Flags().IntVarP(&exitOpts.sshPort, "ssh-port", "p", 0, "SSH port (default: from your SSH config)")
	}
	rem.Flags().StringVar(&exitOpts.name, "name", "", "Name of the saved profile (default: the host)")
	exitCmd.AddCommand(ini, add, rmp, peers, run, dep, rem)
	rootCmd.AddCommand(exitCmd)
}

func runAddPeer(_ *cobra.Command, a []string) error {
	c, err := exitnode.Load(cfg.StateDir)
	if err != nil {
		return err
	}
	if exitOpts.replace {
		c.RemovePeer(a[0]) // fine if there is none
	}
	p, priv, err := c.AddPeer(a[0], exitOpts.publicKey)
	if err != nil {
		return err
	}
	out, err := c.ClientConfig(p, priv)
	if err != nil {
		return err
	}
	if err := c.Save(cfg.StateDir); err != nil {
		return err
	}
	fmt.Print(out) // only the config, so it can go straight into a file
	return nil
}

func runExit(*cobra.Command, []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logf := func(f string, a ...any) { fmt.Printf(f+"\n", a...) }
	stamp := func() time.Time {
		fi, err := os.Stat(exitnode.Path(cfg.StateDir))
		if err != nil {
			return time.Time{}
		}
		return fi.ModTime()
	}
	for ctx.Err() == nil {
		seen := stamp()
		c, err := exitnode.Load(cfg.StateDir)
		if err != nil {
			return err
		}
		ec, err := c.Engine()
		if err != nil {
			return err
		}
		e, err := vpn.RunExit(ec, vpn.Outbound{}, logf)
		if err != nil {
			return err
		}
		logf("listening on UDP port %d for %d clients", e.Port, len(ec.Peers))
		if ec.WrapPort != 0 {
			logf("also inside QUIC and TLS on UDP and TCP port %d", ec.WrapPort)
		}
		// A changed client list restarts the engine; clients reconnect alone.
		for ctx.Err() == nil && stamp().Equal(seen) {
			select {
			case <-ctx.Done():
			case <-e.Done():
				return errors.New("the WireGuard engine stopped")
			case <-time.After(2 * time.Second):
			}
		}
		e.Close()
	}
	return nil
}

// sshRemote runs scripts through the system's ssh, as the person who called
// sudo, so their keys, agent and known hosts apply.
type sshRemote struct {
	host   string
	port   int
	silent bool // fail instead of asking for a password
}

func (s sshRemote) args() []string {
	a := []string{"-o", "ConnectTimeout=15"}
	if s.silent {
		a = []string{"-o", "ConnectTimeout=6", "-o", "BatchMode=yes"}
	}
	if s.port != 0 {
		a = append(a, "-p", strconv.Itoa(s.port))
	}
	return append(a, "--", s.host)
}

func (s sshRemote) Run(script string, stdin io.Reader) (string, error) {
	cmd := exec.Command("ssh", append(s.args(), script)...)
	asCaller(cmd)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, io.MultiWriter(&errb)
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.String(), errors.New(msg)
	}
	return out.String(), nil
}

func splitTarget(s string) (user, host string, err error) {
	user, host, ok := strings.Cut(s, "@")
	if !ok {
		user, host = "", s
	}
	return user, host, vpn.SSHConf{Host: host, User: user}.Validate()
}

func deployName(host string) string {
	if exitOpts.name != "" {
		return exitOpts.name
	}
	return cleanName(host)
}

func runDeploy(_ *cobra.Command, a []string) error {
	user, host, err := splitTarget(a[0])
	if err != nil {
		return err
	}
	name := deployName(host)
	store, err := profileStore()
	if err != nil {
		return err
	}
	r := sshRemote{host: a[0], port: exitOpts.sshPort}
	say := func(s string) { fmt.Println("  " + s) }
	fmt.Printf("Looking at %s...\n", ui.Bold(host))
	t, err := exitnode.Probe(r)
	if err != nil {
		return err
	}
	how := "without root"
	if t.Root && t.Systemd {
		how = "as a locked-down system service"
	}
	say(fmt.Sprintf("%s/%s, the exit will run %s", t.OS, t.Arch, how))

	bin := exitOpts.binary
	if bin == "" {
		if bin, err = findBuild(t.OS, t.Arch, say); err != nil {
			return err
		}
	} else {
		keepBuild(bin, t.OS, t.Arch)
	}
	ep := exitOpts.endpoint
	if ep == "" {
		ep = host
	}
	if !strings.Contains(ep, ":") {
		ep = fmt.Sprintf("%s:%d", ep, exitOpts.port)
	}
	client := exitOpts.client
	if client == "" {
		client = "laptop"
	}
	d, err := exitnode.Deploy(r, t, exitnode.Options{Endpoint: ep, Client: client, Binary: bin, Kernel: exitOpts.kernel}, say)
	if err != nil {
		return err
	}
	if _, err := store.Save(profile.Profile{Name: name, Tunnel: "wireguard"}, d.Config); err != nil {
		return err
	}
	if err := rememberExit(knownExit{Name: name, Target: a[0], SSHPort: exitOpts.sshPort, Kernel: exitOpts.kernel}); err != nil {
		return err
	}
	logger.Info("exit deployed", "host", host, "profile", name)

	say("testing the connection")
	conf, err := vpn.ParseWG(d.Config)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	link, dialErr := vpn.DialWG(ctx, conf, vpn.Outbound{}, func(string, ...any) {})
	if dialErr == nil {
		link.Close()
	}
	fallback := ""
	if !exitOpts.noFallback {
		if err := addFallback(store, r, user, host, name+"-ssh"); err != nil {
			say("no SSH fallback: " + err.Error())
		} else {
			fallback = name + "-ssh"
		}
	}
	fmt.Println()
	if dialErr != nil {
		fmt.Printf("%s The exit runs, but UDP port %s does not answer from here.\n", ui.Yellow("!"), ep[strings.LastIndexByte(ep, ':')+1:])
		if t.Termux {
			fmt.Println("  A VPN app on the phone, such as InviZible, takes the answers. The SSH profile works with it.")
		} else {
			fmt.Println("  Open that UDP port in the server's firewall and in the provider's control panel.")
		}
	} else {
		fmt.Printf("%s The exit answers.\n", ui.Green("ok"))
	}
	fmt.Printf("Connect with:  idspoof vpn up %s", name)
	if fallback != "" {
		fmt.Printf(" %s", fallback)
	}
	fmt.Println()
	if !d.Persistent {
		fmt.Println("It does not start again by itself after a restart of that machine.")
		fmt.Printf("Then run:  idspoof exit start %s\n", name)
	}
	return nil
}

func callerHome() string {
	if h := callerHomeDir(); h != "" {
		return h
	}
	h, _ := os.UserHomeDir()
	return h
}

// hostKeys returns the keys that the user's ssh already trusts for a host.
func hostKeys(r sshRemote) (hostname string, port int, lines string, err error) {
	cmd := exec.Command("ssh", append([]string{"-G"}, r.args()...)...)
	asCaller(cmd)
	out, err := cmd.Output()
	if err != nil {
		return "", 0, "", err
	}
	var files []string
	for _, l := range strings.Split(string(out), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		switch k {
		case "hostname":
			hostname = v
		case "port":
			port, _ = strconv.Atoi(v)
		case "userknownhostsfile", "globalknownhostsfile":
			files = append(files, strings.Fields(v)...)
		}
	}
	look := hostname
	if port != 22 {
		look = fmt.Sprintf("[%s]:%d", hostname, port)
	}
	for _, f := range files {
		f = strings.Replace(f, "~", callerHome(), 1)
		kg := exec.Command("ssh-keygen", "-F", look, "-f", f)
		asCaller(kg)
		o, _ := kg.Output()
		for _, l := range strings.Split(string(o), "\n") {
			if fs := strings.Fields(l); len(fs) >= 3 && !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, "@") {
				lines += look + " " + fs[1] + " " + fs[2] + "\n"
			}
		}
	}
	if lines == "" {
		return "", 0, "", errors.New("its host key is not in your known_hosts file")
	}
	return hostname, port, lines, nil
}

// addFallback makes a key that can only forward connections and saves an SSH
// profile with it, for networks that block UDP.
func addFallback(store *profile.Store, r sshRemote, user, host, name string) error {
	hostname, port, known, err := hostKeys(r)
	if err != nil {
		return err
	}
	dir := filepath.Join(cfg.StateDir, "keys")
	if err := secure.MkdirPrivate(dir); err != nil {
		return err
	}
	key := filepath.Join(dir, name)
	for _, f := range []string{key, key + ".pub"} {
		os.Remove(f)
	}
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "idspoof-"+name, "-f", key).CombinedOutput(); err != nil {
		return fmt.Errorf("making a key: %s", strings.TrimSpace(string(out)))
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		return err
	}
	if err := os.WriteFile(key+".hosts", []byte(known), 0o600); err != nil {
		return err
	}
	// "restrict" removes every right, then only forwarding is given back: the
	// key cannot open a shell or run a program.
	line := `restrict,port-forwarding,command="/bin/false" ` + strings.TrimSpace(string(pub)) + "\n"
	script := fmt.Sprintf(`set -e; umask 077; mkdir -p ~/.ssh; f=~/.ssh/authorized_keys; touch $f
grep -v ' idspoof-%s$' $f >$f.idspoof || true
[ -s $f.idspoof ] && [ -n "$(tail -c1 $f.idspoof)" ] && echo >>$f.idspoof
cat >>$f.idspoof; cat $f.idspoof >$f; rm -f $f.idspoof`, name)
	if _, err := r.Run(script, strings.NewReader(line)); err != nil {
		return err
	}
	if user == "" {
		out, err := r.Run("id -un", nil)
		if err != nil {
			return err
		}
		user = strings.TrimSpace(out)
	}
	c := vpn.SSHConf{Host: hostname, Port: port, User: user, Identity: key, KnownHosts: key + ".hosts"}
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	_, err = store.Save(profile.Profile{Name: name, Tunnel: "ssh"}, string(b))
	return err
}

func runRemove(_ *cobra.Command, a []string) error {
	name, r, err := resolveExit(a[0])
	if err != nil {
		return err
	}
	host := r.host
	t, err := exitnode.Probe(r)
	if err != nil {
		return err
	}
	if err := exitnode.Uninstall(r, t); err != nil {
		return err
	}
	if _, err := r.Run(fmt.Sprintf(`f=~/.ssh/authorized_keys; [ -f $f ] && { grep -v ' idspoof-%s-ssh$' $f >$f.idspoof; cat $f.idspoof >$f; rm -f $f.idspoof; }; true`, name), nil); err != nil {
		return err
	}
	store, err := profileStore()
	if err != nil {
		return err
	}
	store.Delete(name)
	store.Delete(name + "-ssh")
	key := filepath.Join(cfg.StateDir, "keys", name+"-ssh")
	for _, f := range []string{key, key + ".pub", key + ".hosts"} {
		os.Remove(f)
	}
	if err := forgetExit(name); err != nil {
		return err
	}
	logger.Info("exit removed", "host", host)
	fmt.Printf("Removed the exit on %s and its profiles.\n", host)
	return nil
}
