//go:build !windows

package service

// EnsureRecovery is handled by the installed systemd unit on Linux.
func EnsureRecovery() error { return nil }
