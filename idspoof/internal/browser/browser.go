// Package browser prepares a Firefox that tells websites the same story as the
// network persona. Packets can look like Windows while the browser says Linux
// in plain text, and canvas, fonts and graphics recognise one machine anywhere.
package browser

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// Options say what the browser pretends and how it connects.
type Options struct {
	Persona string // windows, macos or linux
	Proxy   string // SOCKS5 address; empty uses the system's connection
	Version string // major version of Firefox, for the user agent
	Fonts   []string
}

type look struct {
	ua, platform, oscpu, app string
	vendor, renderer         string
	fonts                    []string
}

var looks = map[string]look{
	"windows": {
		"Windows NT 10.0; Win64; x64", "Win32", "Windows NT 10.0; Win64; x64", "5.0 (Windows)",
		"Google Inc. (Intel)", "ANGLE (Intel, Intel(R) HD Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)",
		[]string{"Arial", "Arial Black", "Calibri", "Cambria", "Cambria Math", "Comic Sans MS", "Consolas", "Courier New", "Georgia", "Impact", "Segoe UI", "Segoe UI Emoji", "Segoe UI Symbol", "Tahoma", "Times New Roman", "Trebuchet MS", "Verdana"},
	},
	"macos": {
		"Macintosh; Intel Mac OS X 10.15", "MacIntel", "Intel Mac OS X 10.15", "5.0 (Macintosh)",
		"Apple", "Apple M1",
		[]string{"Arial", "Arial Black", "Comic Sans MS", "Courier", "Courier New", "Geneva", "Georgia", "Helvetica", "Helvetica Neue", "Impact", "Menlo", "Monaco", "Tahoma", "Times", "Times New Roman", "Trebuchet MS", "Verdana"},
	},
	"linux": {},
}

// native is the persona that needs no pretending.
func native() string {
	switch runtime.GOOS {
	case "darwin":
		return "macos"
	case "windows":
		return "windows"
	}
	return "linux"
}

// Check reports whether a desktop browser can play the persona.
func Check(persona string) error {
	if _, ok := looks[persona]; ok {
		if persona == "linux" && native() != "linux" {
			return errors.New("the browser can pretend to be windows or macos, or stay what it is")
		}
		return nil
	}
	if persona == "ios" || persona == "android" {
		return fmt.Errorf("a desktop browser cannot pass for %s: it has no touch screen and the wrong size. Use --persona windows or macos", persona)
	}
	return fmt.Errorf("unknown persona %q: use windows, macos or linux", persona)
}

// UserJS is the settings file of the profile.
func UserJS(o Options) (string, error) {
	if err := Check(o.Persona); err != nil {
		return "", err
	}
	p := map[string]any{
		// No first-run pages, questions or reports.
		"browser.aboutwelcome.enabled":                  false,
		"browser.shell.checkDefaultBrowser":             false,
		"datareporting.policy.dataSubmissionEnabled":    false,
		"datareporting.healthreport.uploadEnabled":      false,
		"toolkit.telemetry.enabled":                     false,
		"browser.startup.homepage":                      "about:blank",
		"browser.newtabpage.enabled":                    false,
		"intl.accept_languages":                         "en-US, en",
		"media.peerconnection.ice.default_address_only": true, // WebRTC names no other address
		"network.dns.blockDotOnion":                     false,
		// A canvas that differs in every session.
		"privacy.fingerprintingProtection": true,
	}
	targets := "+CanvasRandomization"
	if l := looks[o.Persona]; o.Persona != native() {
		if o.Version == "" {
			return "", errors.New("the version of Firefox is not known")
		}
		p["general.useragent.override"] = fmt.Sprintf("Mozilla/5.0 (%s; rv:%s.0) Gecko/20100101 Firefox/%s.0", l.ua, o.Version, o.Version)
		p["general.platform.override"] = l.platform
		p["general.oscpu.override"] = l.oscpu
		p["general.appversion.override"] = l.app
		p["webgl.override-unmasked-vendor"] = l.vendor
		p["webgl.override-unmasked-renderer"] = l.renderer
		p["font.system.whitelist"] = strings.Join(allowed(l.fonts, o.Fonts), ", ")
		// The protection would put the real system back.
		targets += ",-NavigatorUserAgent,-HttpUserAgent,-NavigatorPlatform,-NavigatorOscpu,-NavigatorAppVersion"
	}
	p["privacy.fingerprintingProtection.overrides"] = targets
	if o.Proxy != "" {
		host, port, err := net.SplitHostPort(o.Proxy)
		if err != nil {
			return "", fmt.Errorf("proxy %q: %w", o.Proxy, err)
		}
		p["network.proxy.type"] = 1
		p["network.proxy.socks"] = host
		p["network.proxy.socks_port"] = number(port)
		p["network.proxy.socks_version"] = 5
		p["network.proxy.socks_remote_dns"] = true
		p["network.proxy.no_proxies_on"] = ""
		p["network.proxy.failover_direct"] = false // never around the proxy
		p["media.peerconnection.ice.proxy_only"] = true
	}
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		switch v := p[k].(type) {
		case string:
			fmt.Fprintf(&b, "user_pref(%q, %q);\n", k, v)
		default:
			fmt.Fprintf(&b, "user_pref(%q, %v);\n", k, v)
		}
	}
	return b.String(), nil
}

// number keeps a port that is not a number from becoming a script.
func number(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' || n > 65535 {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// allowed lists the fonts websites may find: those of the persona. Where none
// of its text fonts is installed, the free ones of the same size stand in,
// because without any font there is no text.
func allowed(persona, installed []string) []string {
	out := append([]string(nil), persona...)
	have := strings.ToLower("\n" + strings.Join(installed, "\n") + "\n")
	if !strings.Contains(have, "\narial\n") {
		out = append(out, "Liberation Sans", "Liberation Serif", "Liberation Mono")
		if !strings.Contains(have, "\nliberation sans\n") {
			out = append(out, "DejaVu Sans", "DejaVu Serif", "DejaVu Sans Mono", "Noto Sans")
		}
	}
	return append(out, "Twemoji Mozilla") // comes with Firefox everywhere
}

func installedFonts() []string {
	out, err := exec.Command("fc-list", ":", "family").Output()
	if err != nil {
		return nil
	}
	var fs []string
	for _, l := range strings.Split(string(out), "\n") {
		for _, f := range strings.Split(l, ",") {
			fs = append(fs, strings.TrimSpace(f))
		}
	}
	return fs
}

func find(names, paths []string) string {
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func firefox() string {
	return find([]string{"firefox", "firefox-esr"}, []string{
		"/Applications/Firefox.app/Contents/MacOS/firefox",
		filepath.Join(os.Getenv("ProgramFiles"), "Mozilla Firefox", "firefox.exe"),
	})
}

// uniform finds a browser in which all users look the same.
func uniform() string {
	return find([]string{"mullvad-browser", "torbrowser-launcher", "tor-browser"}, []string{
		"/Applications/Mullvad Browser.app/Contents/MacOS/mullvadbrowser",
		"/Applications/Tor Browser.app/Contents/MacOS/firefox",
	})
}

var versionRE = regexp.MustCompile(`Firefox (\d+)\.`)

func majorVersion(bin string) string {
	if out, err := exec.Command(bin, "--version").Output(); err == nil {
		if m := versionRE.FindSubmatch(out); m != nil {
			return string(m[1])
		}
	}
	// On Windows Firefox prints nothing; its settings file has it.
	raw, _ := os.ReadFile(filepath.Join(filepath.Dir(bin), "application.ini"))
	if m := regexp.MustCompile(`(?m)^Version=(\d+)\.`).FindSubmatch(raw); m != nil {
		return string(m[1])
	}
	return ""
}

// Uniform opens a browser that makes everyone look alike.
func Uniform(urls []string) error {
	bin := uniform()
	if bin == "" {
		return errors.New("neither Mullvad Browser nor Tor Browser was found. Mullvad Browser is free and needs no account: https://mullvad.net/browser")
	}
	return exec.Command(bin, urls...).Run()
}

// Run opens Firefox with a new profile and deletes the profile afterwards.
// zone is the time zone websites see; empty keeps the system's.
func Run(o Options, zone string, args []string) error {
	bin := firefox()
	if bin == "" {
		return errors.New("Firefox was not found")
	}
	o.Version = majorVersion(bin)
	o.Fonts = installedFonts()
	js, err := UserJS(o)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp(profileBase(), "idspoof-browser-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "user.js"), []byte(js), 0o600); err != nil {
		return err
	}
	cmd := exec.Command(bin, append([]string{"--no-remote", "--profile", dir}, args...)...)
	if zone != "" {
		cmd.Env = append(os.Environ(), "TZ="+zone)
	}
	// Ctrl+C ends Firefox; the profile must still be deleted.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	defer signal.Stop(stop)
	return cmd.Run()
}

// profileBase is where a profile may be. Firefox from a snap cannot see /tmp.
func profileBase() string {
	if h, err := os.UserHomeDir(); err == nil {
		d := filepath.Join(h, "snap", "firefox", "common")
		if _, err := os.Stat(d); err == nil {
			return d
		}
	}
	return ""
}
