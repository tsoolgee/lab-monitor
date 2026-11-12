//go:build windows

package proc

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"lab-monitor/internal/service/winsys"
	"os"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ImagePath returns the full path of a process (works for other users' processes as SYSTEM).
func ImagePath(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return "", err
	}
	return windows.UTF16ToString(buf[:n]), nil
}

func ownerSID(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return ""
	}
	defer tok.Close()
	u, err := tok.GetTokenUser()
	if err != nil {
		return ""
	}
	return u.User.Sid.String()
}

// List returns all processes with session, owner and image path, and who
// owns the program's file. wantHash computes SHA-256 of each executable.
// Both are cached by path + size + time, so the 1-second scan stays cheap.
func List(wantHash bool) ([]Proc, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	var out []Proc
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		pid := e.ProcessID
		if pid == 0 || pid == 4 {
			continue
		}
		p := Proc{PID: pid}
		windows.ProcessIdToSessionId(pid, &p.SessionID)
		p.UserSID = ownerSID(pid)
		p.Path, _ = ImagePath(pid)
		if p.Path != "" {
			p.Path = longPath(p.Path) // C:\PROGRA~3 -> C:\ProgramData: the same rules for both spellings
			fi := fileFacts(p.Path, wantHash)
			p.SHA256, p.Owner = fi.hash, fi.owner
		}
		out = append(out, p)
	}
	return out, nil
}

// longPath expands 8.3 short names (a program started as C:\PROGRA~3\x.exe
// must meet the same rules as C:\ProgramData\x.exe).
func longPath(p string) string {
	if !strings.Contains(p, "~") {
		return p
	}
	in, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(in, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return p
	}
	return windows.UTF16ToString(buf[:n])
}

type facts struct{ hash, owner string }

var factCache sync.Map // path|size|mtime -> facts

// fileFacts: the file's owner (always) and SHA-256 (when asked), cached until
// the file changes.
func fileFacts(path string, wantHash bool) facts {
	fi, err := os.Stat(path)
	if err != nil {
		return facts{}
	}
	key := fmt.Sprintf("%s|%d|%d", path, fi.Size(), fi.ModTime().UnixNano())
	var f facts
	if v, ok := factCache.Load(key); ok {
		f = v.(facts)
	} else {
		f.owner = fileOwner(path)
	}
	if wantHash && f.hash == "" {
		f.hash = fileHash(path)
	}
	factCache.Store(key, f)
	return f
}

func fileOwner(path string) string {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "" // no permissions on this disk (FAT USB stick): unknown, the path rules decide
	}
	o, _, err := sd.Owner()
	if err != nil || o == nil {
		return ""
	}
	return o.String()
}

func fileHash(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil))
}

// Kill terminates a process.
func Kill(pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return windows.TerminateProcess(h, 1)
}

// KioskSession finds the session where the kiosk user is logged in (0 = none).
func KioskSession(kioskSID string) uint32 {
	ps, err := List(false)
	if err != nil {
		return 0
	}
	for _, p := range ps {
		if p.UserSID == kioskSID && p.SessionID != 0 && strings.EqualFold(baseName(p.Path), "sihost.exe") {
			return p.SessionID
		}
	}
	for _, p := range ps {
		if p.UserSID == kioskSID && p.SessionID != 0 {
			return p.SessionID
		}
	}
	return 0
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// WinLauncher starts programs as the user logged into a session (service runs as SYSTEM).
type WinLauncher struct{}

var ErrNoSession = errors.New("no user in session")

// Launch implements core.Launcher.
func (WinLauncher) Launch(path string, sessionID uint32) error {
	if sessionID == 0 {
		return ErrNoSession
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(sessionID, &tok); err != nil {
		return err
	}
	defer tok.Close()
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, tok, false); err == nil {
		defer windows.DestroyEnvironmentBlock(env)
	}
	path = winsys.Native(path) // a 32-bit service must not start the SysWOW64 copy
	app, _ := windows.UTF16PtrFromString(path)
	cmd, _ := windows.UTF16PtrFromString(`"` + path + `"`)
	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	dir, _ := windows.UTF16PtrFromString(dirName(path))
	si := windows.StartupInfo{Desktop: desk}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	err := windows.CreateProcessAsUser(tok, app, cmd, nil, nil, false,
		windows.CREATE_UNICODE_ENVIRONMENT|windows.CREATE_NEW_PROCESS_GROUP, env, dir, &si, &pi)
	if err != nil {
		return err
	}
	windows.CloseHandle(pi.Thread)
	windows.CloseHandle(pi.Process)
	return nil
}

// LaunchAsSystem starts path with the service's own rights (SYSTEM) on the
// desktop of a user's session: the station's management tools, opened from the
// tray during maintenance, need no Windows administrator password.
func LaunchAsSystem(path string, args string, sessionID uint32) error {
	if sessionID == 0 {
		return ErrNoSession
	}
	var self windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &self); err != nil {
		return err
	}
	defer self.Close()
	var tok windows.Token
	if err := windows.DuplicateTokenEx(self, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &tok); err != nil {
		return err
	}
	defer tok.Close()
	if err := windows.SetTokenInformation(tok, windows.TokenSessionId, (*byte)(unsafe.Pointer(&sessionID)), 4); err != nil {
		return err
	}
	path = winsys.Native(path)
	app, _ := windows.UTF16PtrFromString(path)
	line := `"` + path + `"`
	if args != "" {
		line += " " + args
	}
	cmd, _ := windows.UTF16PtrFromString(line)
	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	dir, _ := windows.UTF16PtrFromString(dirName(path))
	si := windows.StartupInfo{Desktop: desk}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, app, cmd, nil, nil, false, windows.CREATE_NEW_PROCESS_GROUP|windows.CREATE_SUSPENDED, nil, dir, &si, &pi); err != nil {
		return err
	}
	defer windows.CloseHandle(pi.Thread)
	defer windows.CloseHandle(pi.Process)
	// in a job of its own: everything it opens (a file dialog's "Open" too) is
	// inside it, and CloseSystemTools ends all of it at once
	if err := trackSystemTool(pi.Process); err != nil {
		windows.TerminateProcess(pi.Process, 1) // never a SYSTEM window we cannot close later
		return err
	}
	windows.ResumeThread(pi.Thread)
	return nil
}

// trackSystemTool puts a process (and what it will start) in a job that
// CloseSystemTools ends; the job also ends if the service itself dies.
func trackSystemTool(process windows.Handle) error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	lim := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	lim.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&lim)), uint32(unsafe.Sizeof(lim))); err != nil {
		windows.CloseHandle(job)
		return err
	}
	if err := windows.AssignProcessToJobObject(job, process); err != nil {
		windows.CloseHandle(job)
		return err
	}
	sysJobs.Lock()
	sysJobs.list = append(sysJobs.list, job)
	sysJobs.Unlock()
	return nil
}

// the jobs of the management tools started with SYSTEM rights
var sysJobs struct {
	sync.Mutex
	list []windows.Handle
}

// CloseSystemTools ends every management tool started by LaunchAsSystem, with
// everything it opened. Called as soon as the station is not in maintenance:
// a forgotten window must never stay with SYSTEM rights for the next user.
// Returns how many tools were open.
func CloseSystemTools() int {
	sysJobs.Lock()
	jobs := sysJobs.list
	sysJobs.list = nil
	sysJobs.Unlock()
	for _, j := range jobs {
		windows.TerminateJobObject(j, 1)
		windows.CloseHandle(j)
	}
	return len(jobs)
}

func dirName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i > 0 {
		return p[:i]
	}
	return `C:\`
}
