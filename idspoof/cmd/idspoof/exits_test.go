package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/logging"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/profile"
)

const exitConf = `[Interface]
PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.86.0.2/32

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
AllowedIPs = 0.0.0.0/0
Endpoint = 192.168.1.237:51820
`

// phoneIn fills a state directory the way `exit deploy` does.
func phoneIn(t *testing.T, dir string) {
	t.Helper()
	old := cfg.StateDir
	defer func() { cfg.StateDir = old }()
	cfg.StateDir = dir
	store, err := profileStore()
	if err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(dir, "keys")
	os.MkdirAll(keys, 0o700)
	key := filepath.Join(keys, "phone-ssh")
	for f, b := range map[string]string{key: "private", key + ".pub": "public", key + ".hosts": "[192.168.1.237]:8022 ssh-ed25519 AAAA\n"} {
		if err := os.WriteFile(f, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for n, p := range map[string][2]string{"phone": {"wireguard", exitConf},
		"phone-ssh": {"ssh", "host: 192.168.1.237\nport: 8022\nuser: u0_a245\nidentity: " + key + "\nknown_hosts: " + key + ".hosts\n"}} {
		if _, err := store.Save(profile.Profile{Name: n, Tunnel: p[0]}, p[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := rememberExit(knownExit{Name: "phone", Target: "192.168.1.237", SSHPort: 8022}); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestExitGetsANewAddress(t *testing.T) {
	testTUI(t)
	var err error
	if logger, err = logging.New(true, false, ""); err != nil {
		t.Fatal(err)
	}
	phoneIn(t, cfg.StateDir)
	if err := moveExit("phone", "192.168.1.50"); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(cfg.StateDir, "profiles")
	if s := read(t, filepath.Join(dir, "phone.conf")); !strings.Contains(s, "Endpoint = 192.168.1.50:51820") {
		t.Errorf("WireGuard profile: %s", s)
	}
	if s := read(t, filepath.Join(dir, "phone-ssh.yaml")); !strings.Contains(s, "host: 192.168.1.50") {
		t.Errorf("SSH profile: %s", s)
	}
	if s := read(t, filepath.Join(cfg.StateDir, "keys", "phone-ssh.hosts")); s != "[192.168.1.50]:8022 ssh-ed25519 AAAA\n" {
		t.Errorf("host keys: %s", s)
	}
	if name, r, err := resolveExit("phone"); err != nil || name != "phone" || r.host != "192.168.1.50" || r.port != 8022 {
		t.Errorf("%s %+v %v", name, r, err)
	}
	for _, bad := range []string{"", "-oProxyCommand=id", "a b", "me@host"} {
		if moveExit("phone", bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestAdoptProfilesMadeWithoutSudo(t *testing.T) {
	testTUI(t)
	src := filepath.Join(t.TempDir(), "idspoof")
	phoneIn(t, src)
	if n := len(adoptable(src)); n != 2 {
		t.Fatalf("%d profiles to bring over", n)
	}
	if _, err := adoptFrom(src); err != nil {
		t.Fatal(err)
	}
	if s := read(t, filepath.Join(cfg.StateDir, "profiles", "phone-ssh.yaml")); strings.Contains(s, src) {
		t.Errorf("still uses the keys of the other place: %s", s)
	}
	if s := read(t, filepath.Join(cfg.StateDir, "keys", "phone-ssh")); s != "private" {
		t.Errorf("key: %q", s)
	}
	if k := readExits(cfg.StateDir); len(k) != 1 || k[0].Name != "phone" || len(adoptable(src)) != 0 {
		t.Errorf("exits %v", k)
	}
}

func TestExitsOverlay(t *testing.T) {
	m := testTUI(t)
	if m, _ = m.openExits(); m.flow.kind != ovForm {
		t.Error("with no exit the form should open")
	}
	phoneIn(t, cfg.StateDir)
	m, look := m.openExits()
	if look == nil {
		t.Error("the exits are not asked how they are")
	}
	if v := m.viewOverlay(110); m.flow.kind != ovExits || !strings.Contains(v, "phone") || !strings.Contains(v, "8022") {
		t.Fatalf("overlay %d:\n%s", m.flow.kind, v)
	}
	m, cmd := press(t, m, "r")
	if cmd != nil || m.flow.armed != "phone" {
		t.Error("one key press removes an exit")
	}
	if _, cmd = press(t, m, "j", "r"); cmd != nil {
		t.Error("another key does not disarm")
	}
	if _, cmd = press(t, m, "r"); cmd == nil {
		t.Error("the second press does nothing")
	}
	for _, k := range []string{"s", "c"} {
		if _, cmd = press(t, m, k); cmd == nil {
			t.Errorf("%s does nothing", k)
		}
	}
	m, _ = press(t, m, "a")
	if next, cmd := m.submitForm(); cmd != nil || next.(mainModel).flow.formErr == "" {
		t.Error("accepted an empty address")
	}
	m.flow.inputs[0].text = "192.168.1.50"
	if _, cmd := m.submitForm(); cmd == nil {
		t.Error("the new address is not used")
	}
}

// Every key the list offers must do something or say why not.
func TestExitKeysAreNeverSilent(t *testing.T) {
	m := testTUI(t)
	m.flow.kind, m.flow.adoptN = ovExits, 1
	for _, k := range []string{"c", "s", "a", "r", "S", "R"} {
		next, _ := press(t, m, k)
		if !strings.Contains(next.viewOverlay(110), "press i") || next.flow.exitNote == "" {
			t.Errorf("%s says nothing", k)
		}
	}
}

func TestFetchBuildChecksTheSum(t *testing.T) {
	var ar bytes.Buffer
	gz := gzip.NewWriter(&ar)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "x/README.md", Mode: 0o644, Size: 2})
	tw.Write([]byte("hi"))
	tw.WriteHeader(&tar.Header{Name: "x/idspoof", Mode: 0o755, Size: 7})
	tw.Write([]byte("program"))
	tw.Close()
	gz.Close()
	sum := fmt.Sprintf("%x", sha256.Sum256(ar.Bytes()))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/checksums.txt":
			fmt.Fprintf(w, "%s  good.tar.gz\n%064d  bad.tar.gz\n", sum, 0)
		default:
			w.Write(ar.Bytes())
		}
	}))
	defer srv.Close()
	to := filepath.Join(t.TempDir(), "p")
	if err := fetchBuild(srv.Client(), srv.URL+"/", "good.tar.gz", to); err != nil || read(t, to) != "program" {
		t.Errorf("good: %v", err)
	}
	for _, n := range []string{"bad.tar.gz", "unlisted.tar.gz"} {
		f := filepath.Join(t.TempDir(), "p")
		if err := fetchBuild(srv.Client(), srv.URL+"/", n, f); err == nil || fileExists(f) {
			t.Errorf("%s was accepted", n)
		}
	}
}

func TestExitNotes(t *testing.T) {
	for _, c := range []struct {
		k           knownExit
		home, print bool
	}{
		{knownExit{Name: "phone", Target: "192.168.1.237"}, true, true},
		{knownExit{Name: "vps", Target: "me@203.0.113.9"}, false, true},
		{knownExit{Name: "vps", Target: "root@example.org", Kernel: true}, false, false},
		{knownExit{Name: "box", Target: "root@10.0.0.4", Kernel: true}, true, false},
	} {
		got := strings.Join(exitNotes(c.k), " ")
		if strings.Contains(got, "own network") != c.home || strings.Contains(got, "fingerprint") != c.print {
			t.Errorf("%s: %q", c.k.Target, got)
		}
	}
}
