//go:build !windows

package app

import "os"

func protectDir(dir string) error { return os.Chmod(dir, 0o700) }
