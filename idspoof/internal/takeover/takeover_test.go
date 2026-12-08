package takeover

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// fakeSystem is the author's laptop in miniature: every kind of leftover that
// was actually found there.
func fakeSystem(t *testing.T) (System, *[]string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Linux-only feature")
	}
	root := t.TempDir()
	put := func(p, body string, mode os.FileMode) {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	put("etc/systemd/system/macspoof.service", "[Service]\nType=oneshot\nExecStart=/usr/bin/macchanger -r wlan0\n", 0o644)
	put("etc/systemd/system/idspoof-restore.service", "[Service]\nExecStart=/bin/bash -c 'macchanger -p wlan0'\n", 0o644)
	put("etc/systemd/system/backup.service", "[Service]\nExecStart=/usr/bin/rsync -a /home /mnt\n", 0o644)
	os.MkdirAll(filepath.Join(root, "etc/systemd/system/multi-user.target.wants"), 0o755)
	if err := os.Symlink("/etc/systemd/system/macspoof.service", filepath.Join(root, "etc/systemd/system/multi-user.target.wants/macspoof.service")); err != nil {
		t.Fatal(err)
	}
	put("etc/sysctl.d/99-obscure.conf", "# fingerprint\nnet.ipv4.ip_default_ttl = 128      # Windows\nnet.ipv4.tcp_window_scaling = 0\nnet.ipv4.tcp_timestamps = 0\n", 0o644)
	put("etc/sysctl.d/50-mixed.conf", "kernel.panic = 10\nnet/ipv4/tcp_sack=0\n", 0o644)
	put("etc/sysctl.d/30-brave.conf", "kernel.unprivileged_userns_clone=1\n", 0o644)
	put("usr/local/bin/spoof-menu.sh", "#!/bin/bash\n", 0o755)
	put("usr/local/bin/idspoof", "old", 0o755)
	put("usr/local/bin/ttyd", "unrelated", 0o755)
	put("usr/bin/idspoof", "packaged", 0o755)
	put("etc/NetworkManager/system-connections/Home.nmconnection",
		"[connection]\nid=Home\n\n[wifi]\ncloned-mac-address=random\nmac-address-randomization=2\nssid=Home\n\n[wifi-security]\npsk=hunter2secret\n\n[ipv4]\nmethod=auto\n", 0o600)
	put("etc/NetworkManager/system-connections/Plain.nmconnection", "[connection]\nid=Plain\n\n[wifi]\nssid=Plain\n", 0o600)
	put("etc/NetworkManager/conf.d/90-idspoof-persona.conf", "# Generated\n[connection]\n\n[ipv4]\ndhcp-hostname=WIN-ABC123\n", 0o644)
	put("etc/network/if-pre-up.d/macchanger", "#!/bin/sh\n", 0o755)
	put("etc/default/macchanger", "# comment\nENABLE_ON_POST_UP_DOWN=true\n", 0o644)

	var calls []string
	held := false
	live := map[string]string{"net.ipv4.ip_default_ttl": "128", "net.ipv4.tcp_window_scaling": "0", "net.ipv4.tcp_timestamps": "0", "net.ipv4.tcp_sack": "0"}
	sys := System{Root: root, Run: func(name string, args ...string) (string, error) {
		line := strings.Join(append([]string{name}, args...), " ")
		calls = append(calls, line)
		link := filepath.Join(root, "etc/systemd/system/multi-user.target.wants/macspoof.service")
		switch {
		case line == "apt-mark showhold":
			if held {
				return "systemd\nmacchanger", nil
			}
			return "systemd", nil
		case line == "apt-mark hold macchanger":
			held = true
		case line == "apt-mark unhold macchanger":
			held = false
		case line == "systemctl disable macspoof.service":
			os.Remove(link)
		case line == "systemctl enable macspoof.service":
			os.Symlink("/etc/systemd/system/macspoof.service", link)
		case name == "sysctl" && args[0] == "-n":
			return live[args[1]], nil
		case name == "sysctl" && args[0] == "-w":
			k, v, _ := strings.Cut(args[1], "=")
			live[k] = v
		}
		return "", nil
	}}
	return sys, &calls
}

func names(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Kind+"/"+f.Name)
	}
	sort.Strings(out)
	return out
}

func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		var body []byte
		if fi.Mode().IsRegular() {
			body, _ = os.ReadFile(p)
		}
		out[p] = fmt.Sprintf("%v %s", fi.Mode(), body)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestScanFindsCompetitorsOnly(t *testing.T) {
	sys, _ := fakeSystem(t)
	before := snapshot(t, sys.Root)
	got := names(sys.Scan())
	want := []string{
		"binary/idspoof", "binary/spoof-menu.sh",
		"network-profile/Home",
		"networkmanager-config/90-idspoof-persona.conf",
		"package-hook/macchanger", "package/macchanger",
		"service/idspoof-restore.service", "service/macspoof.service",
		"sysctl/50-mixed.conf", "sysctl/99-obscure.conf",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	if !reflect.DeepEqual(before, snapshot(t, sys.Root)) {
		t.Error("Scan changed the system")
	}
	for _, f := range sys.Scan() {
		if strings.Contains(f.Detail, "hunter2secret") {
			t.Error("a finding shows the Wi-Fi password")
		}
		if f.Name == "idspoof-restore.service" && f.Active {
			t.Error("a disabled service is reported as active")
		}
	}
}

func TestApplyThenUndoRestoresEverything(t *testing.T) {
	sys, calls := fakeSystem(t)
	before := snapshot(t, sys.Root)
	st := Store{Dir: filepath.Join(t.TempDir(), "takeover"), Sys: sys}

	res, err := st.Apply(sys.Scan())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res {
		if r.Err != nil {
			t.Errorf("%s: %v", r.Finding.Name, r.Err)
		}
	}
	if left := sys.Scan(); len(left) != 0 {
		t.Errorf("still competing after takeover: %v", names(left))
	}
	mixed, _ := sys.read("/etc/sysctl.d/50-mixed.conf")
	if !strings.Contains(mixed, "kernel.panic = 10") || strings.Contains(mixed, "tcp_sack") {
		t.Errorf("mixed sysctl file: %q", mixed)
	}
	prof, _ := sys.read("/etc/NetworkManager/system-connections/Home.nmconnection")
	if !strings.Contains(prof, "psk=hunter2secret") || !strings.Contains(prof, "ssid=Home") {
		t.Errorf("profile lost unrelated settings: %q", prof)
	}
	if !has(*calls, "sysctl -w net.ipv4.tcp_window_scaling=1") {
		t.Error("window scaling was not switched back on")
	}
	for p, body := range snapshot(t, st.Dir) {
		if strings.Contains(body, "hunter2secret") {
			t.Errorf("Wi-Fi password copied to %s", p)
		}
	}

	und, err := st.Undo()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range und {
		if r.Err != nil {
			t.Errorf("undo %s: %v", r.Change.Name, r.Err)
		}
	}
	after := snapshot(t, sys.Root)
	for p, b := range before {
		a := after[p]
		if strings.HasSuffix(p, "Home.nmconnection") {
			// Key order inside a section does not matter to NetworkManager.
			a, b = sortLines(a), sortLines(b)
		}
		if a != b {
			t.Errorf("%s not restored\n got %q\nwant %q", p, a, b)
		}
	}
	if len(after) != len(before) {
		t.Errorf("%d files after undo, had %d", len(after), len(before))
	}
	if v, _ := sys.Run("sysctl", "-n", "net.ipv4.tcp_window_scaling"); v != "0" {
		t.Errorf("live window scaling = %s after undo, want 0", v)
	}
}

func sortLines(s string) string {
	l := strings.Split(s, "\n")
	sort.Strings(l)
	return strings.Join(l, "\n")
}

func TestUndoKeepsWhatChangedSince(t *testing.T) {
	sys, _ := fakeSystem(t)
	st := Store{Dir: filepath.Join(t.TempDir(), "takeover"), Sys: sys}
	if _, err := st.Apply(sys.Scan()); err != nil {
		t.Fatal(err)
	}
	// The user changes the Wi-Fi password and installs their own script.
	p := sys.path("/etc/NetworkManager/system-connections/Home.nmconnection")
	b, _ := os.ReadFile(p)
	os.WriteFile(p, []byte(strings.Replace(string(b), "hunter2secret", "newpass", 1)), 0o600)
	os.WriteFile(sys.path("/usr/local/bin/spoof-menu.sh"), []byte("mine"), 0o755)

	res, err := st.Undo()
	if err != nil {
		t.Fatal(err)
	}
	prof, _ := sys.read("/etc/NetworkManager/system-connections/Home.nmconnection")
	if !strings.Contains(prof, "psk=newpass") || !strings.Contains(prof, "cloned-mac-address=random") {
		t.Errorf("profile after undo: %q", prof)
	}
	if b, _ := sys.read("/usr/local/bin/spoof-menu.sh"); b != "mine" {
		t.Error("undo overwrote a newer file")
	}
	failed := 0
	for _, r := range res {
		if r.Err != nil {
			failed++
		}
	}
	left, _ := st.Changes()
	if failed != 1 || len(left) != 1 || left[0].Name != "spoof-menu.sh" {
		t.Errorf("failed=%d left=%v, want the one conflicting file kept", failed, left)
	}
}

func TestPersonaKeepsLiveValues(t *testing.T) {
	sys, calls := fakeSystem(t)
	st := Store{Dir: filepath.Join(t.TempDir(), "takeover"), Sys: sys, PersonaActive: true}
	if _, err := st.Apply(sys.Scan()); err != nil {
		t.Fatal(err)
	}
	for _, c := range *calls {
		if strings.HasPrefix(c, "sysctl -w") {
			t.Errorf("changed a live value under a running persona: %s", c)
		}
	}
}
