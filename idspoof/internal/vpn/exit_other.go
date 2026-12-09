//go:build !linux

package vpn

import (
	"errors"

	"golang.zx2c4.com/wireguard/tun"
)

type forwarder struct{}

func (f *forwarder) Close() {}

func startForwarder(ExitConf, int) (tun.Device, *forwarder, error) {
	return nil, nil, errors.New("only a Linux exit can forward packets unchanged")
}
