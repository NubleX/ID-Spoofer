package main

import (
	"testing"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/takeover"
)

func TestMACOwner(t *testing.T) {
	none := func(string) (string, string) { return "", "" }
	random := func(string) (string, string) { return "Home", "random" }
	svc := []takeover.Finding{{Kind: takeover.KindService, Name: "macspoof.service", Controls: []string{takeover.MAC}, Active: true}}
	const a, b = "02:00:00:00:00:01", "7c:25:da:00:00:02"
	for _, c := range []struct {
		name, mac, hw, spoofed string
		comp                   []takeover.Finding
		nm                     func(string) (string, string)
		want                   string
	}{
		{"ours", a, b, "02:00:00:00:00:01", svc, random, "idspoof"},
		{"untouched", b, b, "", svc, random, "hardware"},
		{"network manager", a, b, "", svc, random, "NetworkManager (network Home: random)"},
		{"old service", a, b, "", svc, none, "macspoof.service"},
		{"nobody known", a, b, "", nil, none, "unknown"},
	} {
		if got := macOwner("wlan0", c.mac, c.hw, c.spoofed, c.comp, c.nm); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
