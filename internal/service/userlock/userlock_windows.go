//go:build windows

package userlock

import (
	"errors"
	"fmt"
	"lab-monitor/internal/service/winsys"
	"log"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// apply sets each value that differs; returns how many were changed.
func apply(root registry.Key, vals []Value) (int, error) {
	changed := 0
	for _, v := range vals {
		acc := uint32(registry.QUERY_VALUE | registry.SET_VALUE)
		if root == registry.LOCAL_MACHINE {
			acc |= winsys.HKLM // the real 64-bit view, also from a 32-bit service
		}
		k, _, err := registry.CreateKey(root, v.Key, acc)
		if err != nil {
			return changed, fmt.Errorf("%s: %w", v.Key, err)
		}
		switch {
		case v.Str != nil:
			if cur, _, err := k.GetStringValue(v.Name); err != nil || cur != *v.Str {
				err = k.SetStringValue(v.Name, *v.Str)
				changed++
				if err != nil {
					k.Close()
					return changed, err
				}
			}
		case v.Dw != nil:
			if cur, _, err := k.GetIntegerValue(v.Name); err != nil || uint32(cur) != *v.Dw {
				err = k.SetDWordValue(v.Name, *v.Dw)
				changed++
				if err != nil {
					k.Close()
					return changed, err
				}
			}
		}
		k.Close()
	}
	return changed, nil
}

// --- LSA secret for the autologon password ---

var (
	advapi32                = windows.NewLazySystemDLL("advapi32.dll")
	procLsaOpenPolicy       = advapi32.NewProc("LsaOpenPolicy")
	procLsaStorePrivateData = advapi32.NewProc("LsaStorePrivateData")
	procLsaClose            = advapi32.NewProc("LsaClose")
	procLsaNtStatusToWinErr = advapi32.NewProc("LsaNtStatusToWinError")
)

type lsaUnicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        *uint16
}

type lsaObjectAttributes struct {
	Length                   uint32
	RootDirectory            uintptr
	ObjectName               uintptr
	Attributes               uint32
	SecurityDescriptor       uintptr
	SecurityQualityOfService uintptr
}

func lsaString(s string) lsaUnicodeString {
	if s == "" {
		return lsaUnicodeString{}
	}
	u, _ := windows.UTF16FromString(s)
	n := uint16((len(u) - 1) * 2)
	return lsaUnicodeString{Length: n, MaximumLength: n + 2, Buffer: &u[0]}
}

func ntErr(st uintptr) error {
	if st == 0 {
		return nil
	}
	e, _, _ := procLsaNtStatusToWinErr.Call(st)
	return syscall.Errno(e)
}

// StoreAutologonPassword keeps the kiosk user's password where Winlogon reads
// it for automatic logon, without exposing it in the registry.
func StoreAutologonPassword(password string) error {
	const policyCreateSecret = 0x20
	var oa lsaObjectAttributes
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h uintptr
	if st, _, _ := procLsaOpenPolicy.Call(0, uintptr(unsafe.Pointer(&oa)), policyCreateSecret, uintptr(unsafe.Pointer(&h))); st != 0 {
		return fmt.Errorf("LsaOpenPolicy: %w", ntErr(st))
	}
	defer procLsaClose.Call(h)
	key := lsaString("DefaultPassword")
	val := lsaString(password)
	st, _, _ := procLsaStorePrivateData.Call(h, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&val)))
	return ntErr(st)
}

// --- the guard ---

// Guard keeps autologon, the Shell replacement and the user policies in place.
type Guard struct {
	User       string
	SID        string
	ShellPath  string
	Log        *log.Logger
	Debug      bool // only the kiosk user's own hive; nothing machine-wide
	logoffDone bool
}

// Ensure applies everything that drifted. ok=false means something couldn't be fixed.
func (g *Guard) Ensure() (ok bool) {
	ok = true
	machine := append(AutologonValues(g.User), MachineValues()...)
	if g.Debug {
		machine = nil
	}
	if n, err := apply(registry.LOCAL_MACHINE, machine); err != nil {
		g.Log.Printf("userlock machine: %v", err)
		ok = false
	} else if n > 0 {
		g.Log.Printf("userlock: repaired %d machine values", n)
	}
	// a readable DefaultPassword must never exist (the LSA secret holds it)
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, WinlogonKey, registry.SET_VALUE|registry.QUERY_VALUE|winsys.HKLM); err == nil {
		if _, _, err := k.GetStringValue("DefaultPassword"); err == nil {
			k.DeleteValue("DefaultPassword")
		}
		k.Close()
	}
	// the user's hive is only loaded while the user is logged on
	hive, err := registry.OpenKey(registry.USERS, g.SID, registry.QUERY_VALUE)
	if err != nil {
		return ok
	}
	hive.Close()
	root, err := registry.OpenKey(registry.USERS, g.SID, registry.ALL_ACCESS)
	if err != nil {
		g.Log.Printf("userlock hive: %v", err)
		return false
	}
	n, err := apply(root, UserValues(g.ShellPath))
	root.Close()
	if err != nil {
		g.Log.Printf("userlock user: %v", err)
		return false
	}
	if n > 0 {
		g.Log.Printf("userlock: repaired %d user values", n)
		// first logon ever ran explorer; log off once so the kiosk Shell takes over
		if !g.logoffDone {
			g.logoffDone = true
			g.logoffIfExplorer()
		}
	}
	return ok
}

func (g *Guard) logoffIfExplorer() {
	out, err := exec.Command("tasklist", "/FI", "IMAGENAME eq explorer.exe", "/FO", "CSV", "/NH", "/V").Output()
	if err != nil || !strings.Contains(strings.ToLower(string(out)), strings.ToLower(g.User)) {
		return
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Split(line, `","`)
		if len(f) > 3 && strings.Contains(strings.ToLower(line), strings.ToLower(g.User)) {
			if sess, err := strconv.Atoi(strings.Trim(f[3], `"`)); err == nil && sess > 0 {
				c := exec.Command(winsys.Tool("logoff.exe"), strconv.Itoa(sess))
				c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
				c.Run()
				return
			}
		}
	}
}

var ErrNotAdmin = errors.New("must run as administrator")
