package vpn

import (
	"bytes"
	"testing"
)

func TestPersonaChangesWhileConnected(t *testing.T) {
	r, err := NewRunner(Job{Profiles: []Profile{{Name: "x", Tunnel: "wireguard"}}, Mode: ModeFull}, Env{Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	ttl := func() byte {
		p := make([]byte, 40)
		p[0], p[3], p[8], p[9], p[32] = 0x45, 40, 64, 6, 0x50
		return r.env.persona.Outgoing(bytes.Clone(p))[8]
	}
	for _, c := range []struct {
		persona string
		want    byte
	}{{"", 64}, {"windows", 128}, {"macos", 64}, {"windows", 128}, {"", 64}} {
		if err := r.SetPersona(c.persona); err != nil {
			t.Fatal(err)
		}
		if got := ttl(); got != c.want || r.Status().Persona != c.persona {
			t.Errorf("%q: TTL %d, status %q", c.persona, got, r.Status().Persona)
		}
	}
	r.SetPersona("windows")
	if r.SetPersona("amiga") == nil || ttl() != 128 || r.Status().Persona != "windows" {
		t.Error("an unknown persona must change nothing")
	}
}
