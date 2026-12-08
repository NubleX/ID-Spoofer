package vpn

import (
	"strings"
	"testing"
)

// A stateful pass rule matches only the first packet of a TCP connection, so
// it would cut the connections the tunnel already has.
func TestPassRulesCoverOpenConnections(t *testing.T) {
	rules := pfRules("utun9")
	for _, l := range strings.Split(strings.TrimSpace(rules), "\n") {
		if strings.HasPrefix(l, "pass") && !strings.HasSuffix(l, " no state") {
			t.Errorf("only for new connections: %s", l)
		}
	}
	if err := (command{Args: []string{"/sbin/pfctl", "-n", "-f", "-"}, In: rules}).run(); err != nil && !strings.Contains(err.Error(), "ermission") {
		t.Errorf("pf does not accept the rules: %v", err)
	}
}
