//go:build windows

// Package secure protects station secrets at rest (FR-S6) with DPAPI in
// machine scope: readable by SYSTEM on this computer only, useless if copied.
package secure

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var entropy = []byte("kiosk-station-v1")

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func out(d *windows.DataBlob) []byte {
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(d.Data)))
	return append([]byte(nil), unsafe.Slice(d.Data, d.Size)...)
}

// Protect encrypts b for this machine.
func Protect(b []byte) ([]byte, error) {
	var d windows.DataBlob
	err := windows.CryptProtectData(blob(b), nil, blob(entropy), 0, nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN|windows.CRYPTPROTECT_LOCAL_MACHINE, &d)
	if err != nil {
		return nil, err
	}
	return out(&d), nil
}

// Unprotect decrypts what Protect produced on this machine.
func Unprotect(b []byte) ([]byte, error) {
	var d windows.DataBlob
	err := windows.CryptUnprotectData(blob(b), nil, blob(entropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &d)
	if err != nil {
		return nil, err
	}
	return out(&d), nil
}
