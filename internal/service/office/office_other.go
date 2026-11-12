//go:build !windows

package office

func Set(string, bool) (bool, error) { return false, nil }
