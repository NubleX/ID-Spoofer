package identity

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// machine is a folder that behaves like a system with the given files.
func machine(t *testing.T, files map[string]string) (System, *[]string, func(string) string) {
	t.Helper()
	root := t.TempDir()
	for p, body := range files {
		os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		os.WriteFile(filepath.Join(root, p), []byte(body), 0o644)
	}
	var did []string
	covered := ""
	s := System{Root: root,
		Run:         func(string, ...string) (string, error) { return "", errors.New("no such command") },
		SetHostname: func(n string) error { did = append(did, "kernel "+n); return nil },
		Bind: func(from, to string) error {
			covered = from
			did = append(did, "cover "+strings.TrimPrefix(to, root))
			return nil
		},
		Unbind: func(string) error { covered = ""; return nil }}
	read := func(p string) string {
		f := filepath.Join(root, p)
		if p == "/etc/hostname" && covered != "" {
			f = covered
		}
		b, _ := os.ReadFile(f)
		return string(b)
	}
	return s, &did, read
}

func TestSetName(t *testing.T) {
	s, did, read := machine(t, map[string]string{"/etc/hostname": "kali\n", "/etc/hosts": "127.0.0.1 localhost\n127.0.1.1 kali\n"})
	orig, err := s.SetName("DESKTOP-AAAAAAA")
	if err != nil || orig != "kali" {
		t.Fatalf("%q %v", orig, err)
	}
	if read("/etc/hostname") != "DESKTOP-AAAAAAA\n" || strings.Join(*did, ",") != "kernel DESKTOP-AAAAAAA,cover /etc/hostname" {
		t.Errorf("%q after %v", read("/etc/hostname"), *did)
	}
	if h := read("/etc/hosts"); !strings.Contains(h, "127.0.1.1 kali\n") || !strings.Contains(h, "127.0.1.1\tDESKTOP-AAAAAAA") {
		t.Errorf("both names must resolve:\n%s", h)
	}
	if b, _ := os.ReadFile(filepath.Join(s.Root, "/etc/hostname")); string(b) != "kali\n" {
		t.Errorf("the file on disk became %q", b)
	}
	// Called again in the same boot, the original must not become the spoofed one.
	if orig, _ = s.SetName("DESKTOP-BBBBBBB"); orig != "kali" {
		t.Errorf("original %q", orig)
	}
	s.Unbind("")
	if err := s.Forget(); err != nil || read("/etc/hosts") != "127.0.0.1 localhost\n127.0.1.1 kali\n" {
		t.Errorf("%v\n%s", err, read("/etc/hosts"))
	}
}

func TestEarlyAndNetworkManager(t *testing.T) {
	answer := map[string]string{}
	s := System{Run: func(_ string, a ...string) (string, error) { return answer[strings.Join(a, " ")], nil }}
	if s.Early() {
		t.Error("without an answer it must not count as early")
	}
	answer["is-active network.target"] = "inactive"
	if !s.Early() {
		t.Error("not early")
	}
	if s.NetworkManager() {
		t.Error("NetworkManager out of nowhere")
	}
	answer["is-enabled NetworkManager.service"] = "enabled"
	if !s.NetworkManager() {
		t.Error("enabled but not seen")
	}
}
