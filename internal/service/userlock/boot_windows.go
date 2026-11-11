//go:build windows

package userlock

import (
	"fmt"
	"lab-monitor/internal/service/winsys"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/windows/registry"
)

// EnsureBoot runs the boot hardening commands and blocks the logon-screen tools.
// Returns the commands that failed (empty = all good).
func EnsureBoot() []string {
	var failed []string
	for _, c := range BootCommands {
		cmd := exec.Command(winsys.Tool(c[0]), c[1:]...) // bcdedit is not in SysWOW64
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		out, err := cmd.CombinedOutput()
		// reagentc /disable on an already disabled WinRE may return non-zero with a message
		if err != nil && !(c[0] == "reagentc.exe" && strings.Contains(strings.ToLower(string(out)), "disabled")) {
			failed = append(failed, fmt.Sprintf("%s %s", c[0], strings.Join(c[1:], " ")))
		}
	}
	if _, err := apply(registry.LOCAL_MACHINE, IFEOValues()); err != nil {
		failed = append(failed, "ifeo: "+err.Error())
	}
	return failed
}

// SecureBoot reports whether UEFI Secure Boot is on (known=false: legacy BIOS or unreadable).
func SecureBoot() (on, known bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SecureBoot\State`, registry.QUERY_VALUE|winsys.HKLM)
	if err != nil {
		return false, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("UEFISecureBootEnabled")
	if err != nil {
		return false, false
	}
	return v == 1, true
}
