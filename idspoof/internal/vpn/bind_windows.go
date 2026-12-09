package vpn

import "golang.zx2c4.com/wireguard/conn"

// defaultBind is WireGuard's socket layer. Its own one for Windows fails for
// good when a datagram comes back "port unreachable", after which nothing is
// received any more. Go's sockets switch that report off.
func defaultBind() conn.Bind { return conn.NewStdNetBind() }
