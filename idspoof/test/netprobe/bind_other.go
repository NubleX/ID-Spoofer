//go:build !linux

package main

import (
	"errors"
	"syscall"
)

func onlyInterface(n string) func(_, _ string, c syscall.RawConn) error { return onInterface(n) }

func onInterface(string) func(_, _ string, c syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error { return errors.New("only on Linux") }
}
