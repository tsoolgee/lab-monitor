//go:build windows

package main

import "testing"

// After an update the running kiosk screen is kiosk-shell.exe.old: it must be
// replaced; other programs and the current screen are left alone.
func TestIsStaleShell(t *testing.T) {
	cur := `C:\Program Files\TSOOL GEE\Kiosk\kiosk-shell.exe`
	cases := map[string]bool{
		cur: false,
		`c:\program files\tsool gee\kiosk\KIOSK-SHELL.EXE`:     false,
		`C:\Program Files\TSOOL GEE\Kiosk\kiosk-shell.exe.old`: true,
		`C:\Program Files\TSOOL GEE\Kiosk\kiosk-shell.exe.new`: true,
		`C:\Users\x\Downloads\kiosk-shell.exe`:                 false, // not our install
		`C:\Program Files\TSOOL GEE\Kiosk\kiosk-local-admin.exe`: false,
		"": false,
	}
	for p, want := range cases {
		if got := isStaleShell(p, cur); got != want {
			t.Errorf("%q: got %v", p, got)
		}
	}
}
