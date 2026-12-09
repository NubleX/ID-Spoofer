package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/platform"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/profile"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/tunnel"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/ui"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/vpn"
)

var (
	rootless = map[string]string{"rootless": "yes"}
	// bare commands are small helpers that need no state and no log.
	bare = map[string]string{"rootless": "yes", "bare": "yes"}
)

var vpnCmd = &cobra.Command{
	Use:         "vpn",
	Short:       "Connect through WireGuard, Tor, I2P, SSH or a proxy",
	Annotations: rootless,
	Long: `Connects this machine to the internet through somewhere else.

  idspoof vpn import home.conf          save a WireGuard config
  idspoof vpn import ss://...           save a proxy (ss, socks5, http, ssh)
  idspoof vpn up home                   connect
  idspoof vpn up home tor               try home first, then Tor
  idspoof vpn up auto                   try every saved profile, fastest type first
  idspoof vpn status
  idspoof vpn down

Two modes:
  proxy  opens a SOCKS5 port on ` + vpn.DefaultListen + ` for the programs you point at it.
         Changes nothing on the system and needs no root.
  full   sends all traffic of this machine through the connection. Needs root.

The default is full as root and proxy otherwise.`,
}

var vpnOpts struct {
	mode    string
	listen  string
	name    string
	dns     string
	shape   string
	with    []string
	through []string
	wrap    string
	kill    bool
	yes     bool
	json    bool
}

func init() {
	up := &cobra.Command{Use: "up [profile...]", Short: "Connect; with several profiles, use the first that works", RunE: runVPNUp, SilenceUsage: true}
	up.Flags().StringVar(&vpnOpts.mode, "mode", "", "proxy or full")
	up.Flags().StringVar(&vpnOpts.listen, "listen", vpn.DefaultListen, "SOCKS5 address (loopback only)")
	up.Flags().StringVar(&vpnOpts.dns, "dns", "", "DNS in full mode: an https:// address or an IP (default "+vpn.DefaultDNS+")")
	up.Flags().StringVar(&vpnOpts.shape, "persona", "", "Look like this system to the far side (full mode with WireGuard; default: the active persona)")
	up.Flags().StringSliceVar(&vpnOpts.with, "with", nil, "Also run tor and/or i2p, for .onion and .i2p sites")
	up.Flags().StringSliceVar(&vpnOpts.through, "through", nil, "Run the connection inside these, first one first: a phone, Tor, SSH. The last server then sees their address, and a WireGuard server still gets your persona")
	up.Flags().StringVar(&vpnOpts.wrap, "wrap", "", "Carry WireGuard as udp, quic or tls (default: what works; quic and tls need an exit of this version)")
	up.Flags().BoolVar(&vpnOpts.kill, "kill-switch", false, "Block everything that does not use the connection (full mode)")
	up.Flags().BoolVar(&vpnOpts.yes, "yes", false, "Keep the kill switch without asking")
	down := &cobra.Command{Use: "down", Short: "Disconnect", Args: cobra.NoArgs, RunE: runVPNDown, SilenceUsage: true}
	st := &cobra.Command{Use: "status", Short: "Show the connection", Args: cobra.NoArgs, RunE: runVPNStatus, SilenceUsage: true}
	st.Flags().BoolVar(&vpnOpts.json, "json", false, "Print as JSON")
	list := &cobra.Command{Use: "list", Short: "List saved profiles", Args: cobra.NoArgs, RunE: runVPNList, SilenceUsage: true}
	imp := &cobra.Command{Use: "import <file or address>", Short: "Save a config file or proxy address as a profile", Args: cobra.ExactArgs(1), RunE: runVPNImport, SilenceUsage: true}
	imp.Flags().StringVar(&vpnOpts.name, "name", "", "Profile name (default: from the file or host)")
	rm := &cobra.Command{Use: "remove <profile>", Short: "Delete a saved profile", Args: cobra.ExactArgs(1), RunE: runVPNRemove, SilenceUsage: true}
	check := &cobra.Command{Use: "check", Short: "Ask a public service which address it sees", Args: cobra.NoArgs, RunE: runVPNCheck, SilenceUsage: true}
	vpnCmd.AddCommand(up, down, st, list, imp, rm, check)
	hidden := func(use string, args cobra.PositionalArgs, run func([]string) error) *cobra.Command {
		return &cobra.Command{Use: use, Hidden: true, Annotations: bare, SilenceUsage: true, SilenceErrors: true, Args: args,
			RunE: func(_ *cobra.Command, a []string) error { return run(a) }}
	}
	rootCmd.AddCommand(vpnCmd,
		hidden(vpn.GuardArg, cobra.NoArgs, func([]string) error { return vpn.RunGuard(os.Stdin, os.Stdout) }),
		hidden(vpn.DNSRuleArg, cobra.ExactArgs(1), func(a []string) error { return vpn.SetDNSRule(a[0] == "on") }),
		hidden(vpn.PipeArg, cobra.ExactArgs(3), func(a []string) error { return vpn.RunPipe(a[0], a[1], a[2], os.Stdin, os.Stdout) }),
		&cobra.Command{
			Use: vpn.HelperArg, Hidden: true, Annotations: rootless, SilenceUsage: true, SilenceErrors: true, Args: cobra.NoArgs,
			RunE: func(*cobra.Command, []string) error {
				ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
				defer stop()
				return vpn.RunHelper(ctx, cfg.StateDir, os.Stdin, os.Stdout, os.Stderr)
			},
		})
}

func profileStore() (*profile.Store, error) {
	return profile.NewStore(filepath.Join(cfg.StateDir, "profiles"))
}

func loadVPN(p profile.Profile) (vpn.Profile, error) {
	b, err := os.ReadFile(p.ConfigPath)
	return vpn.Profile{Name: p.Name, Tunnel: p.Tunnel, Body: string(b)}, err
}

// pickProfiles resolves the names given to `vpn up`. tor and i2p work without
// a saved profile.
func pickProfiles(store *profile.Store, names []string) ([]vpn.Profile, string, error) {
	saved, err := store.List()
	if err != nil {
		return nil, "", err
	}
	if len(names) == 0 {
		switch len(saved) {
		case 0:
			return nil, "", errors.New("no saved profile yet: use `idspoof vpn import`, or `idspoof vpn up tor` (or tor-snowflake, tor-obfs4)")
		case 1:
			names = []string{saved[0].Name}
		default:
			return nil, "", errors.New("several profiles are saved: name one, or use `idspoof vpn up auto`")
		}
	}
	if len(names) == 1 && names[0] == "auto" {
		sort.SliceStable(saved, func(i, j int) bool { return vpn.Rank(saved[i].Tunnel) < vpn.Rank(saved[j].Tunnel) })
		names = nil
		for _, p := range saved {
			names = append(names, p.Name)
		}
		if len(names) == 0 {
			return nil, "", errors.New("no saved profile yet")
		}
	}
	byName := map[string]profile.Profile{}
	for _, p := range saved {
		byName[p.Name] = p
	}
	var out []vpn.Profile
	mode := ""
	for _, n := range names {
		p, ok := byName[n]
		switch {
		case ok:
			v, err := loadVPN(p)
			if err != nil {
				return nil, "", err
			}
			out = append(out, v)
			if len(names) == 1 && p.Mode == string(tunnel.ModeSocks) {
				mode = vpn.ModeProxy
			}
		case n == "tor" || n == "i2p":
			out = append(out, vpn.Profile{Name: n, Tunnel: n})
		case n == "tor-snowflake" || n == "tor-obfs4":
			out = append(out, vpn.Profile{Name: n, Tunnel: "tor", Body: "bridge: " + strings.TrimPrefix(n, "tor-") + "\n"})
		default:
			return nil, "", fmt.Errorf("no profile called %q; see `idspoof vpn list`", n)
		}
	}
	return out, mode, nil
}

func runVPNUp(cmd *cobra.Command, args []string) error {
	store, err := profileStore()
	if err != nil {
		return err
	}
	profs, saved, err := pickProfiles(store, args)
	if err != nil {
		return err
	}
	root := platform.EnsurePrivileged() == nil
	mode := vpnOpts.mode
	if mode == "" {
		mode = saved
	}
	if mode == "" {
		mode = vpn.ModeProxy
		if root {
			mode = vpn.ModeFull
		}
	}
	if mode == vpn.ModeFull && !root {
		return errors.New("full mode changes the system's routes and needs root; use sudo, or --mode proxy")
	}
	shape := vpnOpts.shape
	if shape == "" && mode == vpn.ModeFull {
		shape, _ = stateM.Get("PERSONA_TYPE")
	}
	var through []vpn.Profile
	if len(vpnOpts.through) > 0 {
		if through, _, err = pickProfiles(store, vpnOpts.through); err != nil {
			return err
		}
		for _, h := range through {
			for _, p := range profs {
				if h.Name == p.Name {
					return fmt.Errorf("%s cannot run through itself", p.Name)
				}
			}
		}
	}
	switch vpnOpts.wrap {
	case "", vpn.WrapUDP, vpn.WrapQUIC, vpn.WrapTLS:
	default:
		return fmt.Errorf("--wrap takes udp, quic or tls, not %q", vpnOpts.wrap)
	}
	if vpnOpts.kill && !vpnOpts.yes && !interactive() {
		return errors.New("the kill switch needs someone to confirm it; add --yes to keep it without asking")
	}
	if !cfg.Quiet {
		fmt.Printf("Connecting (%s mode)...\n", mode)
	}
	st, err := vpn.Start(cfg.StateDir, vpn.Job{Profiles: profs, Mode: mode, Listen: vpnOpts.listen, DNS: vpnOpts.dns, With: vpnOpts.with, Through: through, Wrap: vpnOpts.wrap, Persona: shape, Kill: vpnOpts.kill, Confirmed: vpnOpts.yes})
	if err != nil {
		return err
	}
	stateM.Set("TUNNEL_PROTOCOL", st.Tunnel)
	stateM.Set("TUNNEL_MODE", map[string]string{vpn.ModeProxy: string(tunnel.ModeSocks), vpn.ModeFull: string(tunnel.ModeTransparent)}[mode])
	logger.Info("vpn connected", "profile", st.Profile, "type", st.Tunnel, "mode", st.Mode)
	printVPN(st)
	if st.Kill == vpn.KillOnTrial {
		return confirmKill()
	}
	return nil
}

// interactive reports whether a person can answer a question here.
func interactive() bool {
	return isatty.IsTerminal(os.Stdin.Fd()) || isatty.IsCygwinTerminal(os.Stdin.Fd())
}

// confirmKill asks whether the machine is still usable. No answer means no.
func confirmKill() error {
	fmt.Printf("\nThe kill switch is on. Check that you still have what you need.\nKeep it? It goes away in %d seconds otherwise. [y/N] ", int(vpn.KillTrial.Seconds()))
	answer := make(chan string, 1)
	go func() {
		l, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		answer <- strings.ToLower(strings.TrimSpace(l))
	}()
	keep := false
	select {
	case a := <-answer:
		keep = a == "y" || a == "yes"
	case <-time.After(vpn.KillTrial):
		fmt.Println()
	}
	if keep {
		if err := vpn.Confirm(cfg.StateDir); err != nil {
			return err
		}
		for range 20 {
			if st, _ := vpn.Current(cfg.StateDir); st.Kill == vpn.KillOn {
				logger.Info("kill switch on")
				fmt.Println("The kill switch stays on until `idspoof vpn down` or a reboot.")
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
		return errors.New("too late: the kill switch is off again, the connection stays")
	}
	fmt.Println("The kill switch goes off again by itself. The connection stays.")
	return nil
}

func printVPN(st vpn.Status) {
	mark := ui.Green(st.State)
	if st.State != vpn.StateUp {
		mark = ui.Yellow(st.State)
	}
	fmt.Printf("%s  %s (%s), %s mode\n", mark, ui.Bold(st.Profile), st.Tunnel, st.Mode)
	if st.State == vpn.StateUp {
		fmt.Printf("  since %s\n", st.Since.Local().Format("15:04:05"))
	}
	if st.Mode == vpn.ModeFull {
		fmt.Printf("  all traffic of this machine uses it; DNS goes to %s\n", st.DNS)
		if st.State != vpn.StateUp {
			fmt.Println("  until it is back nothing gets out; `idspoof vpn down` returns to the direct connection")
		}
	}
	if len(st.Through) > 0 {
		fmt.Printf("  through %s: the server sees that address, not yours\n", strings.Join(st.Through, ", then "))
	}
	if st.Wrap != "" {
		fmt.Printf("  WireGuard travels inside %s\n", strings.ToUpper(st.Wrap))
	}
	if st.Persona != "" && st.Tunnel == "wireguard" {
		fmt.Printf("  packets look like %s; websites see that only if the exit passes them on unchanged\n", st.Persona)
	} else if st.Persona != "" {
		fmt.Printf("  websites see the TCP fingerprint of the exit, not the %s persona\n", st.Persona)
	}
	switch st.Kill {
	case vpn.KillOn:
		fmt.Println("  kill switch on: nothing gets out any other way, except to the local network")
	case vpn.KillOnTrial:
		fmt.Println("  kill switch on trial, not confirmed yet")
	}
	if len(st.With) > 0 {
		fmt.Printf("  next to it: %s\n", strings.Join(st.With, ", "))
	}
	if st.Mode == vpn.ModeProxy {
		fmt.Printf("  point programs at socks5h://%s; everything else still goes out directly\n", st.Listen)
	}
	if st.Error != "" {
		fmt.Printf("  %s\n", st.Error)
	}
}

func runVPNDown(cmd *cobra.Command, args []string) error {
	was, err := vpn.Stop(cfg.StateDir)
	if err != nil {
		return err
	}
	if !was {
		fmt.Println("Not connected.")
		return nil
	}
	stateM.Set("TUNNEL_PROTOCOL", "")
	stateM.Set("TUNNEL_MODE", "")
	logger.Info("vpn disconnected")
	fmt.Println("Disconnected.")
	return nil
}

func runVPNStatus(cmd *cobra.Command, args []string) error {
	st, ok := vpn.Current(cfg.StateDir)
	others := !ok && vpn.TunnelExists()
	if !ok {
		st = vpn.Status{State: vpn.StateDown}
	}
	if others {
		st = vpn.Status{State: vpn.StateUp, Mode: vpn.ModeFull, Error: "started with administrator rights, which the details need too"}
	}
	if vpnOpts.json {
		return json.NewEncoder(os.Stdout).Encode(st)
	}
	if others {
		fmt.Println("A full tunnel started with administrator rights is running.\nSee which one with `sudo idspoof vpn status`.")
		return nil
	}
	if !ok {
		if vpn.Blocked() {
			fmt.Println("Not connected, and the kill switch blocks the direct connection.\nConnect with `idspoof vpn up`, or lift the block with `idspoof vpn down`.")
			return nil
		}
		fmt.Println("Not connected.")
		return nil
	}
	printVPN(st)
	return nil
}

func runVPNList(cmd *cobra.Command, args []string) error {
	store, err := profileStore()
	if err != nil {
		return err
	}
	list, err := store.List()
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Println("No saved profiles. `idspoof vpn import` adds one; tor and i2p need none.")
		return nil
	}
	for _, p := range list {
		fmt.Printf("  %-24s %s\n", p.Name, p.Tunnel)
	}
	return nil
}

func runVPNRemove(cmd *cobra.Command, args []string) error {
	store, err := profileStore()
	if err != nil {
		return err
	}
	if err := store.Delete(args[0]); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("no profile called %q", args[0])
		}
		return err
	}
	fmt.Println("Removed", args[0])
	return nil
}

var notName = regexp.MustCompile(`[^a-z0-9._-]+`)

func cleanName(s string) string {
	s = strings.Trim(notName.ReplaceAllString(strings.ToLower(s), "-"), "-._")
	if len(s) > 48 {
		s = s[:48]
	}
	return s
}

// recognise turns a file's contents or an address into a profile.
func recognise(src, body string) (name, tun, out string, err error) {
	if u, e := url.Parse(src); e == nil && u.Host != "" {
		name = cleanName(u.Hostname())
		switch u.Scheme {
		case "ss", "socks5", "http":
			u.Fragment = ""
			out, err = profile.RenderTun2socks(profile.Tun2socksForm{Proxy: u.String()})
			return name, "tun2socks", out, err
		case "ssh":
			c := vpn.SSHConf{Host: u.Hostname(), User: u.User.Username(), RunAs: os.Getenv("SUDO_USER")}
			if p := u.Port(); p != "" {
				c.Port, _ = strconv.Atoi(p)
			}
			b, e := yaml.Marshal(c)
			return name, "ssh", string(b), e
		}
		return "", "", "", fmt.Errorf("addresses of type %s:// are not supported; use ss, socks5, http or ssh", u.Scheme)
	}
	name = cleanName(strings.TrimSuffix(filepath.Base(src), filepath.Ext(src)))
	var m map[string]any
	switch {
	case strings.Contains(body, "[Interface]"):
		return name, "wireguard", body, nil
	case json.Unmarshal([]byte(body), &m) == nil && m["server_port"] != nil:
		return name, "shadowsocks", body, nil
	case yaml.Unmarshal([]byte(body), &m) == nil && m["proxy"] != nil:
		return name, "tun2socks", body, nil
	case m["server"] != nil:
		return name, "quic", body, nil
	case m["host"] != nil:
		return name, "ssh", body, nil
	}
	return "", "", "", errors.New("this is not a WireGuard, Shadowsocks, Hysteria, SSH or proxy config")
}

func runVPNImport(cmd *cobra.Command, args []string) error {
	src, body := args[0], ""
	if !strings.Contains(src, "://") {
		b, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		body = string(b)
	}
	name, tun, body, err := recognise(src, body)
	if err != nil {
		return err
	}
	if vpnOpts.name != "" {
		name = vpnOpts.name
	}
	store, err := profileStore()
	if err != nil {
		return err
	}
	list, err := store.List()
	if err != nil {
		return err
	}
	for _, p := range list {
		if p.Name == name {
			return fmt.Errorf("a profile called %q exists; choose another with --name, or remove it first", name)
		}
	}
	p, err := store.Save(profile.Profile{Name: name, Tunnel: tun}, body)
	if err != nil {
		return err
	}
	fmt.Printf("Saved %s (%s). Connect with: idspoof vpn up %s\n", ui.Bold(p.Name), p.Tunnel, p.Name)
	if tun == "wireguard" {
		if c, err := vpn.ParseWG(body); err == nil && len(c.Ignored) > 0 {
			fmt.Printf("Not used from this file: %s\n", strings.Join(c.Ignored, ", "))
		}
	}
	return nil
}

// checkURL returns the caller's public address as text. It is run by Mullvad,
// needs no account and is asked only when the user runs `vpn check`.
const checkURL = "https://am.i.mullvad.net/ip"

func runVPNCheck(cmd *cobra.Command, args []string) error {
	st, ok := vpn.Current(cfg.StateDir)
	if !ok || st.State != vpn.StateUp {
		return errors.New("not connected")
	}
	tr := &http.Transport{}
	if st.Mode == vpn.ModeProxy {
		tr.Proxy = http.ProxyURL(&url.URL{Scheme: "socks5h", Host: st.Listen})
	}
	c := http.Client{Timeout: 40 * time.Second, Transport: tr}
	resp, err := c.Get(checkURL)
	if err != nil {
		return fmt.Errorf("the connection is up but the check failed: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 100))
	if err != nil {
		return err
	}
	ip := net.ParseIP(strings.TrimSpace(string(b)))
	if ip == nil {
		return fmt.Errorf("%s gave an unexpected answer", checkURL)
	}
	fmt.Printf("Websites see you as %s\n", ui.Bold(ip.String()))
	return nil
}
