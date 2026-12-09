package exitnode

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/vpn"
)

func TestPeers(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(dir); err == nil {
		t.Error("loaded a missing config")
	}
	c, err := Init(dir, "vpn.example.org", false)
	if err != nil || c.Endpoint != "vpn.example.org:51820" {
		t.Fatalf("%+v %v", c, err)
	}
	p, priv, err := c.AddPeer("phone", "")
	if err != nil || p.Address != "10.86.0.2" || priv == "" {
		t.Fatalf("%+v %v", p, err)
	}
	body, err := c.ClientConfig(p, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vpn.ParseWG(body); err != nil {
		t.Errorf("client config does not parse: %v\n%s", err, body)
	}
	if _, _, err := c.AddPeer("phone", ""); err == nil {
		t.Error("duplicate name accepted")
	}
	if err := c.Save(dir); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(Path(dir))
	if strings.Contains(string(raw), priv) {
		t.Error("the client's private key was stored on the exit")
	}

	// A second init keeps the key and the clients.
	c2, err := Init(dir, "192.0.2.7:443", false)
	if err != nil || c2.PrivateKey != c.PrivateKey || len(c2.Peers) != 1 || c2.Port != 443 {
		t.Errorf("re-init: %+v %v", c2, err)
	}
	if _, err := c2.Engine(); err != nil {
		t.Error(err)
	}
	if err := c2.RemovePeer("phone"); err != nil || len(c2.Peers) != 0 {
		t.Errorf("remove: %v", err)
	}
	for i := 0; ; i++ {
		if _, _, err := c2.AddPeer(fmt.Sprintf("p%d", i), b64zero(i)); err != nil {
			if i != 253 {
				t.Errorf("full after %d clients: %v", i, err)
			}
			break
		}
	}
	os.WriteFile(Path(dir), []byte("private_key: [broken"), 0o600)
	if _, err := Init(dir, "x", false); err == nil {
		t.Error("init replaced a damaged config and its key")
	}
}

func b64zero(int) string { return "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg=" }

func TestEndpointValidation(t *testing.T) {
	for _, bad := range []string{"", "a b", "h;reboot", "$(id)", "h:0", "h:99999", "-x", "h:1;id"} {
		if _, _, err := ParseEndpoint(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// local runs the scripts on this machine, in a scratch home.
type local struct{ home string }

func (l local) Run(script string, stdin io.Reader) (string, error) {
	cmd := exec.Command("sh", "-c", script)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + l.home}
	cmd.Stdin = stdin
	out, err := cmd.Output()
	if ee, ok := err.(*exec.ExitError); ok {
		err = fmt.Errorf("%v: %s", err, ee.Stderr)
	}
	return string(out), err
}

// The scripts run for real, with a stand-in for the idspoof program.
func TestDeployAndUninstall(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the other machine is never Windows")
	}
	home := t.TempDir()
	r := local{home}
	tgt, err := Probe(r)
	if err != nil {
		t.Fatal(err)
	}
	if tgt.OS != runtime.GOOS || tgt.Arch != runtime.GOARCH {
		t.Errorf("probe says %s/%s", tgt.OS, tgt.Arch)
	}
	// Never touch the machine running the tests, whatever it offers.
	tgt = Target{OS: tgt.OS, Arch: tgt.Arch, Dir: home + "/.local/share/idspoof-exit", Bin: home + "/.local/share/idspoof-exit/idspoof"}

	fake := filepath.Join(t.TempDir(), "idspoof")
	log := filepath.Join(home, "calls")
	os.WriteFile(fake, []byte(`#!/bin/sh
echo "$@" >>`+log+`
case "$*" in
*add-peer*) printf '[Interface]\nPrivateKey = PUT-THE-PRIVATE-KEY-HERE\n' ;;
*"exit run"*) exec sleep 60 ;;
esac
`), 0o755)
	d, err := Deploy(r, tgt, Options{Endpoint: "203.0.113.5", Client: "laptop", Binary: fake}, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(log)
	if d.Persistent || strings.Contains(d.Config, "PUT-THE") {
		t.Errorf("result: %+v", d)
	}
	priv := strings.Fields(d.Config)[3]
	if strings.Contains(string(calls), priv) {
		t.Error("the private key was sent to the other machine")
	}
	if !strings.Contains(string(calls), "init --endpoint 203.0.113.5:51820") {
		t.Errorf("calls: %s", calls)
	}
	if err := Uninstall(r, tgt); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tgt.Dir); !os.IsNotExist(err) {
		t.Error("files left behind")
	}
	if _, err := Deploy(r, tgt, Options{Endpoint: "h", Client: "x;id", Binary: fake}, func(string) {}); err == nil {
		t.Error("a client name with shell characters was accepted")
	}
}
