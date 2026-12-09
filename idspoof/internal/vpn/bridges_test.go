package vpn

import (
	"strings"
	"testing"
)

func TestBuiltinBridges(t *testing.T) {
	for _, kind := range []string{"snowflake", "obfs4"} {
		c := TorConf{Bridge: kind, programs: map[string]string{kind: "/usr/bin/x"}}
		rc, err := c.torrc("/data", 9050)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(rc, "UseBridges 1\n") || !strings.Contains(rc, "ClientTransportPlugin "+kind+" exec /usr/bin/x\n") ||
			strings.Count(rc, "\nBridge "+kind+" ") != len(builtinBridges[kind]) {
			t.Errorf("%s:\n%s", kind, rc)
		}
		if err := Check("tor", "bridge: "+kind+"\n"); err != nil {
			t.Errorf("check %s: %v", kind, err)
		}
	}
	if err := Check("tor", "bridge: meek\n"); err == nil {
		t.Error("an unknown kind is accepted")
	}
	// Own lines win over the built-in ones.
	c := TorConf{Bridge: "obfs4", Bridges: []string{"obfs4 192.0.2.1:443 AAAA cert=x iat-mode=0"}, Transport: "/opt/lyrebird"}
	rc, err := c.torrc("/data", 9050)
	if err != nil || strings.Count(rc, "\nBridge ") != 1 || !strings.Contains(rc, "exec /opt/lyrebird\n") {
		t.Errorf("%v\n%s", err, rc)
	}
	if _, err := (TorConf{Bridge: "snowflake"}).torrc("/d", 1); err == nil {
		t.Error("no program, no error")
	}
}

func TestFindTransports(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	c := TorConf{Bridge: "snowflake"}
	if err := c.findTransports(); err == nil || !strings.Contains(err.Error(), "apt install snowflake-client") {
		t.Errorf("%v", err)
	}
}
