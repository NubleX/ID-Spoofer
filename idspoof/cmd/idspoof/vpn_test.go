package main

import (
	"strings"
	"testing"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/profile"
)

const wgBody = "[Interface]\nPrivateKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA=\nAddress=10.0.0.2\n[Peer]\nPublicKey=AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nEndpoint=192.0.2.1:51820\nAllowedIPs=0.0.0.0/0\n"

func TestRecognise(t *testing.T) {
	for _, c := range []struct{ src, body, name, tunnel string }{
		{"/tmp/My Home VPN.conf", wgBody, "my-home-vpn", "wireguard"},
		{"ss.json", `{"server":"192.0.2.1","server_port":8388,"password":"x","method":"aes-256-gcm"}`, "ss", "shadowsocks"},
		{"hy.yaml", "server: example.com:443\nauth: x\n", "hy", "quic"},
		{"p.yaml", "proxy: socks5://127.0.0.1:1\n", "p", "tun2socks"},
		{"socks5://127.0.0.1:9050", "", "127.0.0.1", "tun2socks"},
		{"ssh://me@server.example:2222", "", "server.example", "ssh"},
	} {
		name, tun, body, err := recognise(c.src, c.body)
		if err != nil || name != c.name || tun != c.tunnel {
			t.Errorf("%s: %q %q %v", c.src, name, tun, err)
			continue
		}
		if err := profile.ValidateBody(tun, body); err != nil {
			t.Errorf("%s: does not validate: %v", c.src, err)
		}
	}
	for _, bad := range [][2]string{{"vless://x@y:1", ""}, {"notes.txt", "hello"}} {
		if _, _, _, err := recognise(bad[0], bad[1]); err == nil {
			t.Errorf("%s: accepted", bad[0])
		}
	}
}

func TestPickProfiles(t *testing.T) {
	s, err := profile.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := pickProfiles(s, nil); err == nil {
		t.Error("no profile, no name: accepted")
	}
	if p, _, err := pickProfiles(s, []string{"tor"}); err != nil || len(p) != 1 || p[0].Tunnel != "tor" {
		t.Errorf("tor without a profile: %+v %v", p, err)
	}
	save := func(name, tun, body, mode string) {
		if _, err := s.Save(profile.Profile{Name: name, Tunnel: tun, Mode: mode}, body); err != nil {
			t.Fatal(err)
		}
	}
	save("a-ssh", "ssh", "host: h\n", "")
	save("z-home", "wireguard", wgBody, "socks")
	if _, _, err := pickProfiles(s, nil); err == nil {
		t.Error("two profiles, no name: accepted")
	}
	p, _, err := pickProfiles(s, []string{"auto"})
	if err != nil || len(p) != 2 || p[0].Name != "z-home" || !strings.Contains(p[0].Body, "PrivateKey") {
		t.Errorf("auto: %+v %v; want WireGuard first", p, err)
	}
	if _, mode, _ := pickProfiles(s, []string{"z-home"}); mode != "proxy" {
		t.Errorf("saved mode = %q", mode)
	}
	if _, _, err := pickProfiles(s, []string{"nope"}); err == nil {
		t.Error("unknown name: accepted")
	}
}
