//go:build !windows

package vpn

import "golang.zx2c4.com/wireguard/conn"

func defaultBind() conn.Bind { return conn.NewDefaultBind() }
