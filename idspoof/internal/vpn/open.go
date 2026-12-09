package vpn

import (
	"context"
	"fmt"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Profile is one saved way to connect.
type Profile struct {
	Name   string `json:"name"`
	Tunnel string `json:"tunnel"`
	Body   string `json:"body"` // the config file, with its secrets
}

// Env is what opening a link needs from its surroundings.
type Env struct {
	Out  Outbound
	Via  DialFunc // set: external programs must go out this way
	Base string   // directory for the files of external programs
	Logf Logf
	// Packets lets a WireGuard link carry the system's packets as they are.
	Packets bool
	// Wrap forces how WireGuard is carried: udp, quic or tls. Empty tries
	// them in that order where the server offers them.
	Wrap    string
	persona rewriter
}

// kind describes a connection type.
type kind struct {
	rank    int // order in "auto": fast and direct first
	timeout time.Duration
	open    func(context.Context, Profile, Env) (Link, error)
}

var kinds = map[string]kind{
	"wireguard": {1, 25 * time.Second, openWG},
	"quic": {2, 25 * time.Second, func(ctx context.Context, p Profile, e Env) (Link, error) {
		return OpenHysteria(ctx, p.Body, e)
	}},
	"shadowsocks": {3, 25 * time.Second, func(ctx context.Context, p Profile, e Env) (Link, error) {
		u, err := ssURL(p.Body)
		if err != nil {
			return nil, err
		}
		return OpenProxy(ctx, u, e.Out)
	}},
	"tun2socks": {4, 25 * time.Second, func(ctx context.Context, p Profile, e Env) (Link, error) {
		var c struct {
			Proxy string `yaml:"proxy"`
		}
		if err := yaml.Unmarshal([]byte(p.Body), &c); err != nil {
			return nil, fmt.Errorf("the proxy profile is not valid YAML")
		}
		return OpenProxy(ctx, c.Proxy, e.Out)
	}},
	"ssh": {5, 30 * time.Second, func(ctx context.Context, p Profile, e Env) (Link, error) {
		var c SSHConf
		if err := strict(p.Body, &c); err != nil {
			return nil, err
		}
		return OpenSSH(ctx, c, e)
	}},
	"tor": {7, 3 * time.Minute, func(ctx context.Context, p Profile, e Env) (Link, error) {
		var c TorConf
		if err := strict(p.Body, &c); err != nil {
			return nil, err
		}
		return OpenTor(ctx, c, e)
	}},
	"tor-over-vpn": {8, 4 * time.Minute, openTorOverVPN},
	"i2p": {9, time.Minute, func(ctx context.Context, p Profile, e Env) (Link, error) {
		var c I2PConf
		if err := strict(p.Body, &c); err != nil {
			return nil, err
		}
		return OpenI2P(ctx, c, e)
	}},
}

func openWG(ctx context.Context, p Profile, e Env) (Link, error) {
	c, err := ParseWG(p.Body)
	if err != nil {
		return nil, err
	}
	return dialWG(ctx, c, e)
}

// Supported reports whether a tunnel name can be opened.
func Supported(tunnel string) bool { _, ok := kinds[tunnel]; return ok }

// Rank orders tunnels for "auto".
func Rank(tunnel string) int { return kinds[tunnel].rank }

// Check validates a config without connecting.
func Check(tunnel, body string) error {
	switch tunnel {
	case "wireguard", "tor-over-vpn":
		_, err := ParseWG(body)
		return err
	case "shadowsocks":
		_, err := ssURL(body)
		return err
	case "quic":
		_, _, err := hysteriaConf(body, 1)
		return err
	case "ssh":
		var c SSHConf
		if err := strict(body, &c); err != nil {
			return err
		}
		return c.Validate()
	case "tor":
		var c TorConf
		if err := strict(body, &c); err != nil {
			return err
		}
		// The transport programs are looked for when connecting.
		lines, err := c.bridges()
		if err != nil {
			return err
		}
		c.programs = map[string]string{}
		for _, k := range bridgeKinds(lines) {
			c.programs[k] = "/checked/later"
		}
		_, err = c.torrc("/", 1)
		return err
	case "i2p":
		var c I2PConf
		if err := strict(body, &c); err != nil {
			return err
		}
		if c.Outproxy != "" && !outproxyRe.MatchString(c.Outproxy) {
			return fmt.Errorf("the outproxy must look like http://name.i2p")
		}
	}
	return nil
}

// strict decodes YAML and rejects settings it does not know, so a typo is an
// error and not a silently ignored option.
func strict(body string, into any) error {
	d := yaml.NewDecoder(strings.NewReader(body))
	d.KnownFields(true)
	if err := d.Decode(into); err != nil && err.Error() != "EOF" {
		return fmt.Errorf("reading the profile: %w", err)
	}
	return nil
}

// Open connects using one profile.
func Open(ctx context.Context, p Profile, e Env) (Link, error) {
	k, ok := kinds[p.Tunnel]
	if !ok {
		return nil, fmt.Errorf("connection type %q is not supported", p.Tunnel)
	}
	ctx, cancel := context.WithTimeout(ctx, k.timeout)
	defer cancel()
	return k.open(ctx, p, e)
}

// stacked is a link that runs inside another one.
type stacked struct {
	Link
	under Link
}

func (s *stacked) Healthy() error {
	if err := s.under.Healthy(); err != nil {
		return err
	}
	return s.Link.Healthy()
}

func (s *stacked) packets() *shared {
	if p, ok := s.Link.(interface{ packets() *shared }); ok {
		return p.packets()
	}
	return nil
}

func (s *stacked) carriedBy() string {
	if c, ok := s.Link.(interface{ carriedBy() string }); ok {
		return c.carriedBy()
	}
	return ""
}

func (s *stacked) Close() error {
	err := s.Link.Close()
	s.under.Close()
	return err
}

// openTorOverVPN gives Tor the VPN as its only way out, so the network sees
// the VPN and the VPN sees Tor.
func openTorOverVPN(ctx context.Context, p Profile, e Env) (Link, error) {
	e.Packets = false // everything must pass through Tor
	under, err := openWG(ctx, p, e)
	if err != nil {
		return nil, fmt.Errorf("VPN layer: %w", err)
	}
	e.Via = under.DialContext
	tor, err := OpenTor(ctx, TorConf{}, e)
	if err != nil {
		under.Close()
		return nil, fmt.Errorf("Tor layer: %w", err)
	}
	return &stacked{tor, under}, nil
}
