package securefile

import (
	"errors"
	"os"
)

// MkdirTemp protects a new workspace before any sensitive output is written.
func MkdirTemp(parent, pattern string) (string, error) {
	dir, err := os.MkdirTemp(parent, pattern)
	if err != nil {
		return "", err
	}
	if err := protectDirectory(dir); err != nil {
		os.Remove(dir)
		return "", err
	}
	return dir, nil
}

// EnsurePrivateDir creates a private directory or verifies that an existing
// directory is real, non-linked, and restricted to private ownership/ACLs.
func EnsurePrivateDir(path string) error {
	if err := os.Mkdir(path, 0700); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		return checkPrivateDir(path)
	}
	if err := protectDirectory(path); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}
