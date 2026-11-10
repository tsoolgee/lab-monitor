// Package userlock locks down the Windows account the kiosk runs as and keeps
// it that way (task T-16, spec SEC-H1..H4, FR-K1):
//
//   - automatic logon of the kiosk user at boot (the password lives in the LSA
//     secret "DefaultPassword", never in the readable registry value);
//   - the kiosk user's shell is kiosk-shell.exe instead of explorer;
//   - per-user policies: no Task Manager, no lock/switch user/change password,
//     no Run, no Win-key shortcuts, no registry tools, no cmd, no Sticky-Keys popup.
//
// The service re-checks all of it every minute and repairs what changed.
package userlock

// Value is one registry value: a string or a DWORD.
type Value struct {
	Key  string // under the root (HKLM or HKU\<SID>)
	Name string
	Str  *string
	Dw   *uint32
}

func s(v string) *string { return &v }
func d(v uint32) *uint32 { return &v }

// WinlogonKey is the machine Winlogon key.
const WinlogonKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`

// AutologonValues: HKLM values for automatic logon (no password here).
func AutologonValues(user string) []Value {
	return []Value{
		{Key: WinlogonKey, Name: "AutoAdminLogon", Str: s("1")},
		{Key: WinlogonKey, Name: "ForceAutoLogon", Str: s("1")}, // log the kiosk user back in after any logoff
		{Key: WinlogonKey, Name: "DefaultUserName", Str: s(user)},
		{Key: WinlogonKey, Name: "DefaultDomainName", Str: s(".")},
	}
}

// MachineValues: HKLM hardening that applies to everyone.
func MachineValues() []Value {
	sys := `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	return []Value{
		{Key: sys, Name: "HideFastUserSwitching", Dw: d(1)},
		{Key: sys, Name: "DisableAutomaticRestartSignOn", Dw: d(1)},
	}
}

// UserValues: values under HKU\<kiosk SID> (applied while the user's hive is loaded).
func UserValues(shellPath string) []Value {
	sys := `Software\Microsoft\Windows\CurrentVersion\Policies\System`
	exp := `Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`
	return []Value{
		{Key: `Software\Microsoft\Windows NT\CurrentVersion\Winlogon`, Name: "Shell", Str: s(shellPath)},
		{Key: sys, Name: "DisableTaskMgr", Dw: d(1)},
		{Key: sys, Name: "DisableLockWorkstation", Dw: d(1)},
		{Key: sys, Name: "DisableChangePassword", Dw: d(1)},
		{Key: sys, Name: "DisableRegistryTools", Dw: d(1)},
		{Key: exp, Name: "NoRun", Dw: d(1)},
		{Key: exp, Name: "NoWinKeys", Dw: d(1)},
		{Key: exp, Name: "NoLogoff", Dw: d(1)},
		{Key: exp, Name: "NoControlPanel", Dw: d(1)},
		{Key: exp, Name: "NoDriveTypeAutoRun", Dw: d(255)},
		{Key: `Software\Policies\Microsoft\Windows\System`, Name: "DisableCMD", Dw: d(1)},
		{Key: `Control Panel\Accessibility\StickyKeys`, Name: "Flags", Str: s("506")},
		{Key: `Control Panel\Accessibility\ToggleKeys`, Name: "Flags", Str: s("58")},
		{Key: `Control Panel\Accessibility\Keyboard Response`, Name: "Flags", Str: s("122")},
	}
}
