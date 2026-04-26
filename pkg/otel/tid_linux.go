//go:build linux
// +build linux

package otel

import "syscall"

func getTID() uint32 {
	return uint32(syscall.Gettid())
}
