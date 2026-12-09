package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/browser"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/vpn"
)

var browserOpts struct {
	persona, proxy, zone string
	uniform              bool
}

func init() {
	c := &cobra.Command{
		Use:   "browser [url]...",
		Short: "Open a browser that tells websites the same story as the persona",
		Long: `Opens Firefox with a new profile that is deleted when you close it. User agent,
platform, graphics and fonts match the persona, and the canvas changes every
time. Your own Firefox profile is not touched.

A website that looks closely can still notice that something is pretended. To
disappear in a crowd instead, use --uniform: Mullvad Browser or Tor Browser,
in which all users look the same.`,
		Annotations: map[string]string{"rootless": "1"},
		RunE:        runBrowser,
	}
	f := c.Flags()
	f.StringVar(&browserOpts.persona, "persona", "", "windows, macos or linux (default: the active persona, or windows)")
	f.StringVar(&browserOpts.proxy, "proxy", "", "SOCKS5 address (default: the running VPN, if it is in proxy mode)")
	f.StringVar(&browserOpts.zone, "timezone", "", "Time zone websites see, such as Europe/Paris (default: UTC through Tor or I2P, otherwise your own)")
	f.BoolVar(&browserOpts.uniform, "uniform", false, "Open Mullvad Browser or Tor Browser instead")
	rootCmd.AddCommand(c)
}

// browserArgs is the command line for the active persona and connection.
func browserArgs() []string {
	persona, proxy, zone := browserOpts.persona, browserOpts.proxy, browserOpts.zone
	if persona == "" {
		persona, _ = stateM.Get("PERSONA_TYPE")
	}
	if persona == "" {
		persona = "windows"
	}
	if st, ok := vpn.Current(cfg.StateDir); ok {
		if proxy == "" && st.Mode == vpn.ModeProxy {
			proxy = st.Listen
		}
		if zone == "" && (st.Tunnel == "tor" || st.Tunnel == "i2p") {
			zone = "UTC"
		}
	}
	args := []string{"browser", "--persona=" + persona}
	if proxy != "" {
		args = append(args, "--proxy="+proxy)
	}
	if zone != "" {
		args = append(args, "--timezone="+zone)
	}
	if browserOpts.uniform {
		args = append(args, "--uniform")
	}
	return args
}

func runBrowser(cmd *cobra.Command, urls []string) error {
	cmd.SilenceUsage = true
	for _, u := range urls {
		if strings.HasPrefix(u, "-") {
			return fmt.Errorf("%q is not an address", u)
		}
	}
	args := browserArgs()
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		// A browser must not run as root, so the person behind sudo runs it.
		c, err := browserAsCaller(append(append(args, "--"), urls...))
		if err != nil {
			return err
		}
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		return c.Run()
	}
	if browserOpts.uniform {
		return browser.Uniform(urls)
	}
	o := browser.Options{}
	zone := ""
	for _, a := range args[1:] {
		k, v, _ := strings.Cut(a, "=")
		switch k {
		case "--persona":
			o.Persona = v
		case "--proxy":
			o.Proxy = v
		case "--timezone":
			zone = v
		}
	}
	if !cfg.Quiet {
		fmt.Printf("Opening Firefox as %s. Its profile is deleted when you close it.\n", o.Persona)
	}
	return browser.Run(o, zone, urls)
}

func browserAsCaller(args []string) (*exec.Cmd, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	c := exec.Command(self, args...)
	if runtime.GOOS == "windows" {
		return c, nil
	}
	asCaller(c)
	if c.SysProcAttr == nil && os.Geteuid() == 0 {
		return nil, errors.New("a browser must not run as root; start idspoof with sudo from your own account")
	}
	return c, nil
}

// openBrowser starts the browser next to the TUI, which can be closed.
func openBrowser() tea.Msg {
	c, err := browserAsCaller(browserArgs())
	if err != nil {
		return noticeMsg{err.Error(), false}
	}
	var out bytes.Buffer
	c.Stderr = &out
	ownSession(c)
	if err := c.Start(); err != nil {
		return noticeMsg{err.Error(), false}
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			why, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(out.String()), "Error: "), "\n")
			if why == "" {
				why = err.Error()
			}
			return noticeMsg{"browser: " + why, false}
		}
		return noticeMsg{"the browser was closed", true}
	case <-time.After(2 * time.Second):
		return noticeMsg{"browser opened; its profile is deleted when you close it", true}
	}
}
