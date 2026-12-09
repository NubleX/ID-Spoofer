package vpn

import "strings"

// uplinkRoute is the default route that does not lead into a tunnel.
type uplinkRoute struct {
	card, gateway string
	scoped        bool // it also exists for sockets tied to the card
	halved        bool // a tunnel has taken over the rest
}

// readRoutes reads the output of `netstat -rn -f inet` on macOS.
func readRoutes(table string) uplinkRoute {
	var r, alone uplinkRoute
	col := -1
	scoped := map[[2]string]bool{}
	halved := false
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
		if col <= 0 || len(f) <= col {
			continue
		}
		tunnel := strings.HasPrefix(f[col], "utun") || strings.HasPrefix(f[col], "ipsec")
		if f[0] == "0/1" && tunnel {
			halved = true
		}
		if f[0] != "default" || tunnel {
			continue
		}
		if strings.Contains(f[2], "I") {
			scoped[[2]string{f[col], f[1]}] = true
			if alone.card == "" {
				alone = uplinkRoute{card: f[col], gateway: f[1]}
			}
		} else if r.card == "" {
			r = uplinkRoute{card: f[col], gateway: f[1]}
		}
	}
	if r.card == "" {
		r = alone
	}
	r.scoped, r.halved = scoped[[2]string{r.card, r.gateway}], halved
	return r
}
