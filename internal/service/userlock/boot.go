package userlock

// Boot and logon-screen hardening (spec §12 items 3 and 10).
//
// The BIOS/UEFI password and "no boot from USB" are set by hand on each PC
// (they can't be set from Windows). Windows-side, the service:
//   - disables the Windows Recovery Environment and the advanced boot menu, so
//     Shift+Restart / failed boots don't open a recovery command prompt;
//   - reports when Secure Boot is off (then a different OS could be booted);
//   - blocks the accessibility tools reachable from the Windows logon screen
//     (Utilman, Sticky Keys, On-Screen Keyboard, Narrator, Magnifier), a known
//     way to get a SYSTEM command prompt. Cost: they are off for everyone.

// BootCommands are run (idempotently) as SYSTEM.
var BootCommands = [][]string{
	{"reagentc.exe", "/disable"},
	{"bcdedit.exe", "/set", "{current}", "recoveryenabled", "No"},
	{"bcdedit.exe", "/set", "{current}", "bootstatuspolicy", "IgnoreAllFailures"},
	{"bcdedit.exe", "/set", "{current}", "bootmenupolicy", "Standard"},
	{"bcdedit.exe", "/set", "{bootmgr}", "displaybootmenu", "No"},
	{"bcdedit.exe", "/set", "{globalsettings}", "advancedoptions", "false"},
	{"bcdedit.exe", "/set", "{globalsettings}", "optionsedit", "false"},
}

// BlockedAtLogon are the logon-screen accessibility tools.
var BlockedAtLogon = []string{"utilman.exe", "sethc.exe", "osk.exe", "Narrator.exe", "Magnify.exe", "AtBroker.exe"}

// blockedDebugger does not exist: Windows refuses to start the tool.
const blockedDebugger = `C:\Windows\System32\kiosk-blocked-tool.exe`

// IFEOValues: Image File Execution Options entries that stop the tools above.
func IFEOValues() []Value {
	var out []Value
	for _, exe := range BlockedAtLogon {
		out = append(out, Value{Key: `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\` + exe,
			Name: "Debugger", Str: s(blockedDebugger)})
	}
	return out
}
