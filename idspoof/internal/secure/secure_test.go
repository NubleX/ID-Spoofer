package secure

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestMkdirPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "b")
	if err := MkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, key} {
		if err := checkPrivate(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if b, err := os.ReadFile(key); err != nil || string(b) != "secret" {
		t.Errorf("owner cannot read back: %q %v", b, err)
	}
}

func TestMkdirPrivateLeavesSharedDirsAlone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("modes only")
	}
	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := MkdirPrivate(shared); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(shared); fi.Mode().Perm() != 0o755 {
		t.Errorf("mode of an existing directory changed to %v", fi.Mode())
	}
}
