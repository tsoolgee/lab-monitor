//go:build windows

package app

import (
	"golang.org/x/sys/windows"
)

// protectDir limits the data folder to SYSTEM and Administrators (the database
// holds the CA key and the signing key), removing inherited permissions.
func protectDir(dir string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		// development run without admin rights: locking the folder to SYSTEM and
		// Administrators would lock us out of it
		return nil
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
