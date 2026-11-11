package core

import (
	"path/filepath"
	"testing"
)

func TestUpdateTarget(t *testing.T) {
	inst := filepath.Join("C:", "K")
	st := &Station{InstallDir: inst}
	both := map[string]string{serviceExe: "a", serviceX64Exe: "b", "kiosk-shell.exe": "c"}
	only32 := map[string]string{serviceExe: "a"}
	defer func(f func() bool) { Is64BitOS = f }(Is64BitOS)
	for _, tc := range []struct {
		os64       bool
		files      map[string]string
		name, want string
		skip       bool
	}{
		{true, both, serviceExe, "", true},
		{true, both, serviceX64Exe, filepath.Join(inst, serviceExe), false},
		{false, both, serviceExe, filepath.Join(inst, serviceExe), false},
		{false, both, serviceX64Exe, "", true},
		{true, only32, serviceExe, filepath.Join(inst, serviceExe), false}, // an older package still updates
		{true, both, "kiosk-shell.exe", filepath.Join(inst, "kiosk-shell.exe"), false},
	} {
		Is64BitOS = func() bool { return tc.os64 }
		got, skip := st.updateTarget(tc.name, tc.files)
		if got != tc.want || skip != tc.skip {
			t.Errorf("%v %s: got %q %v", tc.os64, tc.name, got, skip)
		}
	}
	abs, _ := filepath.Abs(filepath.Join("x", "b.exe"))
	if updatePath(inst, "a.exe") != filepath.Join(inst, "a.exe") || updatePath(inst, abs) != abs {
		t.Fatal("updatePath")
	}
}
