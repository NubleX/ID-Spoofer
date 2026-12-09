package identity

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHostsLine(t *testing.T) {
	const own = "127.0.0.1\tlocalhost\n127.0.1.1\tkali   kali.lan # mine\n\n::1 ip6-localhost\n"
	one := hostsWith(own, "DESKTOP-AAAAAAA")
	if !strings.HasPrefix(one, strings.TrimRight(own, "\n")) {
		t.Errorf("the user's lines changed:\n%s", one)
	}
	two := hostsWith(one, "DESKTOP-BBBBBBB")
	if strings.Contains(two, "AAAAAAA") || strings.Count(two, hostsMark) != 1 || !strings.Contains(two, "127.0.1.1\tDESKTOP-BBBBBBB") {
		t.Errorf("second boot:\n%s", two)
	}
	if got := hostsWith(two, ""); got != own {
		t.Errorf("not the original:\n%q\n%q", got, own)
	}
}

func TestNames(t *testing.T) {
	s := ""
	for _, n := range []string{"a", "b", "a", "c"} {
		s = Names(s, n)
	}
	if s != "c,a,b" {
		t.Errorf("got %q", s)
	}
	for i := range 30 {
		s = Names(s, strings.Repeat("x", i+1))
	}
	if n := len(strings.Split(s, ",")); n != 10 {
		t.Errorf("kept %d names", n)
	}
}

func TestClearLocks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no such links on Windows")
	}
	home := t.TempDir()
	lock := func(dir, to string) string {
		p := filepath.Join(home, dir, "SingletonLock")
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.Symlink(to, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old := lock(".config/Claude", "DESKTOP-AAAAAAA-4242")
	brave := lock(".config/BraveSoftware/Brave-Browser", "kali-17")
	flat := lock(".var/app/org.chromium.Chromium/config/chromium", "kali-18")
	other := lock(".config/shared-from-nas", "otherpc-99")
	deep := lock(".config/a/b/c/d/e", "kali-1")
	file := filepath.Join(home, ".config", "x", "SingletonLock")
	os.MkdirAll(filepath.Dir(file), 0o700)
	os.WriteFile(file, []byte("kali-1"), 0o600)

	got := ClearLocks(home, []string{"DESKTOP-AAAAAAA", "kali", ""})
	if len(got) != 3 {
		t.Errorf("removed %v", got)
	}
	for p, gone := range map[string]bool{old: true, brave: true, flat: true, other: false, deep: false, file: false} {
		if _, err := os.Lstat(p); os.IsNotExist(err) != gone {
			t.Errorf("%s: gone = %v, want %v", p, os.IsNotExist(err), gone)
		}
	}
}
