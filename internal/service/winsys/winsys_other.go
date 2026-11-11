//go:build !windows

package winsys

import "runtime"

func Wow64() bool             { return false }
func X64OS() bool             { return runtime.GOARCH == "amd64" }
func Tool(name string) string { return name }
func Native(p string) string  { return p }

const (
	HKLM   = 0
	Also32 = 0
)
