package vpn

import "strings"

// defaultInterface reads the interface of the default route from the output of
// macOS's netstat, skipping tunnels.
func defaultInterface(table string) string {
	col := -1
	for _, l := range strings.Split(table, "\n") {
		f := strings.Fields(l)
		if len(f) > 3 && f[0] == "Destination" {
			for i, h := range f {
				if h == "Netif" {
					col = i
				}
			}
			continue
		}
		if col > 0 && len(f) > col && f[0] == "default" && !strings.HasPrefix(f[col], "utun") && !strings.HasPrefix(f[col], "ipsec") {
			return f[col]
		}
	}
	return ""
}
