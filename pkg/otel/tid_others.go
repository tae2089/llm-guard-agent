//go:build !linux
// +build !linux

package otel

import "os"

func getTID() uint32 {
	// Fallback to PID for non-linux systems where TID is not easily accessible via syscall
	return uint32(os.Getpid())
}
