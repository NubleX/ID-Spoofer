//go:build darwin || windows

package vpn

import (
	"errors"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"
)

// macOS and Windows have no packet marks. Our own connections are tied to the
// network card that leads to the internet, whatever the routes say.

var uplinkCache struct {
	sync.Mutex
	at   time.Time
	name string
	i4   int
	i6   int
}

// uplink returns the interface with the default route, not counting tunnels.
// It is asked for often, so the answer is kept for two seconds.
func uplink() (name string, i4, i6 int) {
	c := &uplinkCache
	c.Lock()
	defer c.Unlock()
	if time.Since(c.at) > 2*time.Second {
		c.name, c.i4, c.i6 = findUplink()
		c.at = time.Now()
	}
	return c.name, c.i4, c.i6
}

func bypass() (Outbound, error) {
	return Outbound{
		names:  newNameCache(),
		uplink: func() string { n, _, _ := uplink(); return n },
		Control: func(network, address string, c syscall.RawConn) error {
			if host, _, err := net.SplitHostPort(address); err == nil {
				if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
					return nil
				}
			}
			_, i4, i6 := uplink()
			six := strings.HasSuffix(network, "6")
			i := i4
			if six {
				i = i6
			}
			if i == 0 {
				return errors.New("this machine has no network connection")
			}
			var err error
			if e := c.Control(func(fd uintptr) { err = tieTo(fd, i, six) }); e != nil {
				return e
			}
			return err
		},
	}, nil
}
