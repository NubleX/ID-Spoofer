//go:build !linux

package main

import (
	"errors"
	"syscall"
)

func onInterface(string) func(_, _ string, c syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error { return errors.New("only on Linux") }
}
