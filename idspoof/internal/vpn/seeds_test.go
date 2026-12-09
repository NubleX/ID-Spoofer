package vpn

import (
	"testing"
	"time"
)

// Lines as i2pd 2.59 writes them.
func TestSeedWatch(t *testing.T) {
	now := time.Now()
	run := func(line string, n int, after time.Duration) (hits int) {
		w := seedWatch{start: now}
		for range n {
			if w.bad(line, now.Add(after)) {
				hits++
			}
		}
		return hits
	}
	if n := run("01:08:27@63/error - Identity: Buffer length 0 is too small", 100, time.Second); n != 1 {
		t.Errorf("a list of empty peers is reported %d times", n)
	}
	const alone = "01:08:29@930/error - Tunnels: Can't create outbound tunnel, no peers available"
	if n := run(alone, 100, 20*time.Second); n != 0 {
		t.Error("gave up while it was still starting")
	}
	if n := run(alone, 100, 2*time.Minute); n != 1 {
		t.Errorf("no peers after two minutes is reported %d times", n)
	}
	if n := run("01:08:26@63/warn - Profiling: No profile yet", 500, time.Hour); n != 0 {
		t.Error("ordinary lines count")
	}
	s := seeds{list: []string{"a", "b"}, at: 1}
	if s.next(); s.current() != "a" {
		t.Error("the list does not go round")
	}
}
