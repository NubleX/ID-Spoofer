//go:build !windows && !linux

package vpn

import "syscall"

func dieWithParent(*syscall.SysProcAttr) {}
