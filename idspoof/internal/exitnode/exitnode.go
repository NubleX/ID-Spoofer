// Package exitnode manages an exit: a machine that other ID-Spoofer (or plain
// WireGuard) clients use as their way to the internet.
package exitnode

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"gopkg.in/yaml.v3"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/profile"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/vpn"
)

// DefaultPort is WireGuard's usual port.
const DefaultPort = 51820

// Clients get addresses from this range; .1 is the exit itself.
var network = netip.MustParsePrefix("10.86.0.0/24")

// Peer is one client.
type Peer struct {
	Name      string `yaml:"name"`
	PublicKey string `yaml:"public_key"`
	Address   string `yaml:"address"`
}

// Conf is the exit's configuration file.
type Conf struct {
	PrivateKey string `yaml:"private_key"`
	// Endpoint is how clients reach this machine: host:port.
	Endpoint string `yaml:"endpoint"`
	Port     int    `yaml:"port"`
	Peers    []Peer `yaml:"peers"`
	// Kernel: see vpn.ExitConf.
	Kernel bool `yaml:"kernel,omitempty"`
	// WrapPort takes WireGuard inside QUIC and TLS. 0 means Port+1, -1 off.
	WrapPort int `yaml:"wrap_port,omitempty"`
}

// wrapPort is the port of wrapped WireGuard, or 0.
func (c *Conf) wrapPort() int {
	switch {
	case c.WrapPort < 0:
		return 0
	case c.WrapPort > 0:
		return c.WrapPort
	case c.Port < 65535:
		return c.Port + 1
	}
	return 0
}

var (
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,47}$`)
	hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
)

// Path is the configuration file inside a state directory.
func Path(dir string) string { return filepath.Join(dir, "exit.yaml") }

// Load reads the configuration.
func Load(dir string) (*Conf, error) {
	b, err := os.ReadFile(Path(dir))
	if os.IsNotExist(err) {
		return nil, errors.New("this machine is not an exit yet; run `idspoof exit init --endpoint host:port`")
	}
	if err != nil {
		return nil, err
	}
	var c Conf
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", Path(dir), err)
	}
	return &c, nil
}

// Save writes the configuration in one step.
func (c *Conf) Save(dir string) error {
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	tmp := Path(dir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, Path(dir))
}

// ParseEndpoint accepts host or host:port.
func ParseEndpoint(s string) (endpoint string, port int, err error) {
	host, ps, err := net.SplitHostPort(s)
	if err != nil {
		host, ps = s, strconv.Itoa(DefaultPort)
	}
	port, err = strconv.Atoi(ps)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("the port must be 1-65535")
	}
	if net.ParseIP(host) == nil && !hostRe.MatchString(host) {
		return "", 0, fmt.Errorf("%q is not a valid host name or address", host)
	}
	return net.JoinHostPort(host, ps), port, nil
}

// Init creates the configuration, or updates the endpoint of an existing one
// while keeping its key and clients.
func Init(dir, endpoint string, kernel bool) (*Conf, error) {
	ep, port, err := ParseEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	c, err := Load(dir)
	if err != nil {
		if _, e := os.Stat(Path(dir)); e == nil {
			return nil, err // present but unreadable: do not replace its key
		}
		priv, _, err := profile.NewWGKeypair()
		if err != nil {
			return nil, err
		}
		c = &Conf{PrivateKey: priv}
	}
	c.Endpoint, c.Port, c.Kernel = ep, port, kernel
	return c, c.Save(dir)
}

// PublicKey is what clients know the exit by.
func (c *Conf) PublicKey() (string, error) { return profile.WGPublicFromPrivate(c.PrivateKey) }

// AddPeer registers a client. With an empty publicKey a key pair is made and
// the private half returned; it is not stored.
func (c *Conf) AddPeer(name, publicKey string) (p Peer, private string, err error) {
	if !nameRe.MatchString(name) {
		return p, "", errors.New("the name may use a-z 0-9 . _ - and must start with a letter or digit")
	}
	used := map[string]bool{network.Addr().Next().String(): true}
	for _, q := range c.Peers {
		if q.Name == name {
			return p, "", fmt.Errorf("a client called %s exists already", name)
		}
		used[q.Address] = true
	}
	if publicKey == "" {
		if private, publicKey, err = profile.NewWGKeypair(); err != nil {
			return p, "", err
		}
	} else if b, err := base64.StdEncoding.DecodeString(publicKey); err != nil || len(b) != 32 {
		return p, "", errors.New("the public key is not a WireGuard key")
	}
	for a := network.Addr().Next(); network.Contains(a.Next()); a = a.Next() {
		if !used[a.String()] {
			p = Peer{name, publicKey, a.String()}
			c.Peers = append(c.Peers, p)
			return p, private, nil
		}
	}
	return p, "", errors.New("this exit has no free client address left")
}

// RemovePeer forgets a client.
func (c *Conf) RemovePeer(name string) error {
	for i, p := range c.Peers {
		if p.Name == name {
			c.Peers = append(c.Peers[:i], c.Peers[i+1:]...)
			return nil
		}
	}
	return fmt.Errorf("no client called %s", name)
}

// ClientConfig renders the WireGuard config for a client. IPv6 is sent into
// the tunnel too, so it cannot leak past it.
func (c *Conf) ClientConfig(p Peer, private string) (string, error) {
	pub, err := c.PublicKey()
	if err != nil {
		return "", err
	}
	if private == "" {
		private = "PUT-THE-PRIVATE-KEY-HERE"
	}
	wrap := ""
	if port := c.wrapPort(); port != 0 {
		ec, err := c.Engine()
		if err != nil {
			return "", err
		}
		wrap = "# Also inside QUIC and TLS, for ID-Spoofer; other programs skip this line.\n" + vpn.WrapFor(ec.PrivateKey, port).String() + "\n"
	}
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s/32\nDNS = 9.9.9.9, 149.112.112.112\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n%s",
		private, p.Address, pub, c.Endpoint, wrap), nil
}

// Engine translates the file for the vpn package.
func (c *Conf) Engine() (vpn.ExitConf, error) {
	out := vpn.ExitConf{Port: c.Port, Kernel: c.Kernel, WrapPort: c.wrapPort()}
	key := func(s string) (k [32]byte, err error) {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(b) != 32 {
			return k, errors.New("the configuration holds a damaged key")
		}
		copy(k[:], b)
		return k, nil
	}
	var err error
	if out.PrivateKey, err = key(c.PrivateKey); err != nil {
		return out, err
	}
	for _, p := range c.Peers {
		q := vpn.ExitPeer{Name: p.Name}
		if q.PublicKey, err = key(p.PublicKey); err != nil {
			return out, err
		}
		if q.Address, err = netip.ParseAddr(p.Address); err != nil {
			return out, err
		}
		out.Peers = append(out.Peers, q)
	}
	return out, nil
}
