//go:build windows

package pipe

import (
	"context"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SDDL: SYSTEM full; Administrators and the kiosk user read/write. Nobody else
// can even open the pipe (SEC-IPC1). The client process is then identified by
// the OS (SEC-IPC2), not by anything it sends.
func pipeSDDL(kioskSID string) string {
	s := "D:P(A;;GA;;;SY)(A;;GRGW;;;BA)"
	if kioskSID != "" {
		s += "(A;;GRGW;;;" + kioskSID + ")"
	}
	return s
}

// Listener accepts pipe clients until ctx ends.
type Listener struct {
	KioskSID  string
	ShellPath string // installed Shell executable; clients with this image are "the Shell"
	Backend   Backend
	Policy    Policy
	OnError   func(error)
}

func imageOf(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func isAdmin(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok) != nil {
		return false
	}
	defer tok.Close()
	if u, err := tok.GetTokenUser(); err == nil && u.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return true
	}
	if !tok.IsElevated() {
		return false
	}
	admins, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	ok, _ := tok.IsMember(admins)
	return ok
}

// Serve runs the accept loop.
func (l *Listener) Serve(ctx context.Context) error {
	sd, err := windows.SecurityDescriptorFromString(pipeSDDL(l.KioskSID))
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name, _ := windows.UTF16PtrFromString(Name)
	for ctx.Err() == nil {
		h, err := windows.CreateNamedPipe(name,
			windows.PIPE_ACCESS_DUPLEX,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
			windows.PIPE_UNLIMITED_INSTANCES, 64<<10, 64<<10, 0, sa)
		if err != nil {
			return err
		}
		connected := make(chan error, 1)
		go func() { connected <- windows.ConnectNamedPipe(h, nil) }()
		select {
		case <-ctx.Done():
			windows.CloseHandle(h) // unblocks ConnectNamedPipe
			return nil
		case err := <-connected:
			if err != nil && err != windows.ERROR_PIPE_CONNECTED {
				windows.CloseHandle(h)
				continue
			}
		}
		var pid uint32
		windows.GetNamedPipeClientProcessId(h, &pid)
		var sess uint32
		windows.ProcessIdToSessionId(pid, &sess)
		img := imageOf(pid)
		ci := ClientInfo{PID: pid, Image: img, SessionID: sess, Admin: isAdmin(pid),
			Shell: l.ShellPath != "" && strings.EqualFold(img, l.ShellPath)}
		f := os.NewFile(uintptr(h), Name)
		go func() {
			defer f.Close()
			if err := Serve(ctx, f, l.Backend, ci, l.Policy); err != nil && l.OnError != nil && !strings.Contains(err.Error(), "EOF") {
				l.OnError(err)
			}
		}()
	}
	return nil
}
