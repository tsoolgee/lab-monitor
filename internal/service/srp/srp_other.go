//go:build !windows

package srp

func Apply(string, []Rule) (bool, error) { return false, nil }
func Remove(string) (bool, error)        { return false, nil }
