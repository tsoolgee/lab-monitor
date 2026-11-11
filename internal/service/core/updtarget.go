package core

import (
	"os"
	"path/filepath"
	"runtime"
)

// Where each file of a station update goes. The package carries both service
// builds: kiosk-service.exe (32-bit, for 32-bit Windows) and
// kiosk-service-x64.exe (64-bit Windows: a 32-bit service there sees a
// redirected registry and System32). The kiosk file browser goes to its own folder.

// Is64BitOS reports a 64-bit Windows (set by the Windows host; GOARCH elsewhere).
var Is64BitOS = func() bool { return runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" }

const (
	serviceExe    = "kiosk-service.exe"
	serviceX64Exe = "kiosk-service-x64.exe"
	explorerExe   = "KosherExplorer.exe"
)

// ExplorerInstallDir is the folder of the kiosk file browser (Setup puts it in
// Program Files (x86) on 64-bit Windows, as the installer is 32-bit).
func ExplorerInstallDir() string {
	var cands []string
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles"} {
		if d := os.Getenv(env); d != "" {
			cands = append(cands, filepath.Join(d, "TSOOL GEE", "Kosher Explorer"))
		}
	}
	for _, c := range cands {
		if fi, err := os.Stat(c); err == nil && fi.IsDir() {
			return c
		}
	}
	if len(cands) > 0 {
		return cands[0]
	}
	return ""
}

// updateTarget: the path a file of the update replaces, or skip.
// files is the whole package: the 32-bit service is skipped only when the
// 64-bit one is there to replace it.
func (s *Station) updateTarget(name string, files map[string]string) (dst string, skip bool) {
	switch name {
	case serviceExe:
		if _, has64 := files[serviceX64Exe]; has64 && Is64BitOS() {
			return "", true // the 64-bit build is installed instead
		}
	case serviceX64Exe:
		if !Is64BitOS() {
			return "", true
		}
		return filepath.Join(s.InstallDir, serviceExe), false
	case explorerExe:
		d := ExplorerInstallDir()
		if d == "" {
			return "", true
		}
		os.MkdirAll(d, 0o755)
		return filepath.Join(d, explorerExe), false
	}
	return filepath.Join(s.InstallDir, name), false
}

// updatePath turns a recorded update entry into a path (old records are names in the install folder).
func updatePath(installDir, n string) string {
	if filepath.IsAbs(n) {
		return n
	}
	return filepath.Join(installDir, n)
}
