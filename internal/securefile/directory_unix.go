//go:build !windows

package securefile

import "os"

func protectDirectory(string) error { return nil }

func checkPrivateDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return ErrUnsafe
	}
	return nil
}
