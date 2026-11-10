//go:build !windows

package secure

// Protect is a no-op off Windows (development only; file permissions protect it).
func Protect(b []byte) ([]byte, error) { return append([]byte(nil), b...), nil }

// Unprotect is a no-op off Windows.
func Unprotect(b []byte) ([]byte, error) { return append([]byte(nil), b...), nil }
