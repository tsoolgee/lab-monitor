//go:build windows

// Package winsys keeps the station service correct whatever its own build is:
// a 32-bit service on 64-bit Windows (WOW64) is shown a redirected registry
// (HKLM\SOFTWARE -> WOW6432Node) and System32 (-> SysWOW64, which has no
// bcdedit.exe or logoff.exe). Setup and updates install the 64-bit service on
// 64-bit Windows, but a station in transition, or a portable install, may run
// the 32-bit one there.
package winsys

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	once  sync.Once
	wow64 bool
	x64   bool
)

func detect() {
	once.Do(func() {
		var pm, nm uint16
		if err := windows.IsWow64Process2(windows.CurrentProcess(), &pm, &nm); err == nil {
			wow64 = pm != 0    // IMAGE_FILE_MACHINE_UNKNOWN = not under WOW64
			x64 = nm == 0x8664 // IMAGE_FILE_MACHINE_AMD64 (ARM64 Windows: false — run the 32-bit build)
			return
		}
		var w bool
		windows.IsWow64Process(windows.CurrentProcess(), &w) // older Windows 10
		wow64 = w
		x64 = w || runtime.GOARCH == "amd64"
	})
}

// Wow64 reports a 32-bit process on 64-bit Windows.
func Wow64() bool { detect(); return wow64 }

// X64OS reports 64-bit x64 Windows (where the 64-bit service build belongs).
func X64OS() bool { detect(); return x64 }

// HKLM is the access flag for the real (64-bit) HKLM view; OR it into every HKLM access.
const HKLM = registry.WOW64_64KEY

// Also32 is the 32-bit view (machine settings 32-bit programs read, e.g. the proxy).
const Also32 = registry.WOW64_32KEY

func systemRoot() string {
	if r := os.Getenv("SystemRoot"); r != "" {
		return r
	}
	return `C:\Windows`
}

// Tool returns the path of a Windows tool in the real System32 (Sysnative from WOW64).
func Tool(name string) string {
	dir := "System32"
	if Wow64() {
		dir = "Sysnative"
	}
	return filepath.Join(systemRoot(), dir, name)
}

// Native maps a path under System32 to what a 32-bit process must use to reach the real file.
func Native(p string) string {
	if !Wow64() {
		return p
	}
	sys := filepath.Join(systemRoot(), "System32") + `\`
	if len(p) >= len(sys) && strings.EqualFold(p[:len(sys)], sys) {
		return filepath.Join(systemRoot(), "Sysnative", p[len(sys):])
	}
	return p
}
