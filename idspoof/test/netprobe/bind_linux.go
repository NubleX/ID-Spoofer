package main

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func onlyInterface(name string) func(_, _ string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), name) })
		return err
	}
}

func onInterface(name string) func(_, _ string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		i, err := net.InterfaceByName(name)
		if err != nil {
			return err
		}
		c.Control(func(fd uintptr) {
			x := uint32(i.Index)
			be := x<<24 | x>>24 | (x&0xff00)<<8 | (x>>8)&0xff00 // network byte order
			err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_UNICAST_IF, int(int32(be)))
		})
		return err
	}
}
