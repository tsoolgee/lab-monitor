// Package proc controls processes in the kiosk session (task T-12, spec FR-W1..W5):
// which processes may run (Scan), keeping the Shell alive (Watchdog), and
// starting programs as the kiosk user (Windows implementation in win_windows.go).
package proc

import (
	"path/filepath"
	"strings"
	"time"

	"lab-monitor/internal/matcher"
)

// Proc is one running process.
type Proc struct {
	PID       uint32
	SessionID uint32
	UserSID   string
	Path      string
	SHA256    string // filled only when the policy has hash rules
	// Owner: the SID that owns the program's file ("" = unknown, e.g. a USB
	// stick without permissions). Every file the kiosk user creates is theirs.
	Owner string
}

// SystemAllow are OS locations a user session needs (taskhostw, RuntimeBroker,
// ctfmon...). Shells and LOLBins inside them are still blocked by the matcher's
// always_block list, which is checked first. AppLocker (Pro) is the floor.
var SystemAllow = []matcher.AppRule{
	{Kind: matcher.KindPath, Value: `c:\windows\system32\`},
	{Kind: matcher.KindPath, Value: `c:\windows\syswow64\`},
	{Kind: matcher.KindPath, Value: `c:\windows\systemapps\`},
	{Kind: matcher.KindPath, Value: `c:\windows\immersivecontrolpanel\`},
}

// UserFacingSystemApps are programs inside the OS folders that a user opens
// (from the desktop, the Start menu or "Open with"). The OS folders are allowed
// for the background processes a session needs, so these are blocked
// separately: they run only when the catalog allows them explicitly
// (e.g. the "Notepad" preset). Settings (SystemSettings.exe) is here too.
var UserFacingSystemApps = []string{
	"notepad.exe", "calc.exe", "mspaint.exe", "write.exe", "wordpad.exe", "charmap.exe",
	"snippingtool.exe", "screensketch.exe", "stikynot.exe", "xpsrchvw.exe", "mstsc.exe",
	"msinfo32.exe", "dxdiag.exe", "perfmon.exe", "resmon.exe", "cleanmgr.exe", "dfrgui.exe",
	"systemsettings.exe", "msra.exe", "quickassist.exe", "winver.exe", "magnify.exe",
	"narrator.exe", "psr.exe", "recdisc.exe", "rstrui.exe", "sdclt.exe", "osk.exe",
	"fsquirt.exe", "eudcedit.exe", "iexpress.exe", "mip.exe", "wmplayer.exe", "notepad++.exe",
}

func userFacingSystemApp(path string) bool {
	n := strings.ToLower(filepath.Base(path))
	for _, x := range UserFacingSystemApps {
		if n == x {
			return true
		}
	}
	return false
}

// storeAppAllowed: on Windows 11, System32\notepad.exe (and Paint) start the
// Store app under Program Files\WindowsApps. It is allowed when the catalog
// allows the program of the same name.
func storeAppAllowed(path string, prof matcher.AppProfile) bool {
	p := strings.ToLower(path)
	if !strings.Contains(p, `\program files\windowsapps\`) {
		return false
	}
	name := strings.ToLower(filepath.Base(p))
	alias := map[string]string{"calculatorapp.exe": "calc.exe", "notepad.exe": "notepad.exe", "mspaint.exe": "mspaint.exe"}
	want, ok := alias[name]
	if !ok {
		return false
	}
	for _, r := range prof.Apps {
		if r.Kind == matcher.KindPath && strings.ToLower(filepath.Base(r.Value)) == want {
			return true
		}
	}
	return false
}

// ScanInput is everything Scan needs.
type ScanInput struct {
	Procs      []Proc
	KioskSID   string
	Profile    matcher.AppProfile // from the signed policy
	InstallDir string             // the Shell and our tools live here
	Paused     bool               // maintenance / F8 exit
}

// Verdict for one process.
type Verdict struct {
	Proc   Proc
	Reason string
}

// Scan returns the kiosk user's processes that must be terminated.
// Only processes owned by the kiosk user are judged; SYSTEM processes in the
// same session (csrss, dwm, winlogon...) are never touched.
func Scan(in ScanInput) []Verdict {
	if in.Paused || in.KioskSID == "" {
		return nil
	}
	prof := in.Profile
	prof.Apps = append(append([]matcher.AppRule{}, prof.Apps...), SystemAllow...)
	if in.InstallDir != "" {
		prof.Apps = append(prof.Apps, matcher.AppRule{Kind: matcher.KindPath, Value: strings.TrimRight(in.InstallDir, `\/`) + `\`})
	}
	var out []Verdict
	for _, p := range in.Procs {
		if p.UserSID != in.KioskSID || p.Path == "" {
			continue
		}
		if p.Owner != "" && p.Owner == in.KioskSID &&
			!matcher.Verified(matcher.ProcInfo{Path: p.Path, SHA256: p.SHA256}, in.Profile) {
			// the kiosk user made this file (copied, downloaded, saved): never a
			// program of the catalog, wherever it is - also inside a folder that is
			// allowed as a whole (a writable folder in System32, C:\anything)
			out = append(out, Verdict{Proc: p, Reason: "user_file"})
			continue
		}
		info := matcher.ProcInfo{Path: p.Path, FileName: filepath.Base(p.Path), SHA256: p.SHA256}
		if storeAppAllowed(p.Path, in.Profile) { // Windows 11 Store Notepad / Calculator / Paint
			continue
		}
		if userFacingSystemApp(p.Path) {
			// allowed only by the policy itself, never by the OS-folder rule
			if d, _ := matcher.Decide(info, in.Profile, nil, nil); d != matcher.Allowed {
				out = append(out, Verdict{Proc: p, Reason: "not_in_catalog"})
			}
			continue
		}
		d, why := matcher.Decide(info, prof, nil, nil)
		if d == matcher.Blocked && (prof.EnforceBlock || why == "always_block" || why == "blocked_location") {
			out = append(out, Verdict{Proc: p, Reason: why})
		}
	}
	return out
}

// Watchdog actions.
const (
	ActNone       = ""
	ActRestart    = "restart_shell"
	ActReboot     = "reboot"
	ActQuarantine = "quarantine"
)

// WatchdogState is persisted across reboots.
type WatchdogState struct {
	Restarts []int64 `json:"restarts"` // unix times of recent Shell restarts
	Reboots  []int64 `json:"reboots"`  // unix times of watchdog reboots
}

// Watchdog limits (FR-W3: restart -> reboot -> quarantine, never a reboot loop).
const (
	MaxRestarts   = 3
	RestartWindow = 5 * time.Minute
	MaxReboots    = 3
	RebootWindow  = time.Hour
)

func recent(ts []int64, now int64, win time.Duration) []int64 {
	var out []int64
	for _, t := range ts {
		if now-t < int64(win/time.Second) {
			out = append(out, t)
		}
	}
	return out
}

// Decide is called when the Shell is found dead. It records the action taken.
func (w *WatchdogState) Decide(now int64) string {
	w.Restarts = recent(w.Restarts, now, RestartWindow)
	w.Reboots = recent(w.Reboots, now, RebootWindow)
	switch {
	case len(w.Restarts) < MaxRestarts:
		w.Restarts = append(w.Restarts, now)
		return ActRestart
	case len(w.Reboots) < MaxReboots:
		w.Reboots = append(w.Reboots, now)
		w.Restarts = nil
		return ActReboot
	default:
		return ActQuarantine
	}
}
