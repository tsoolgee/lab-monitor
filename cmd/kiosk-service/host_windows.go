//go:build windows

package main

import (
	"errors"
	"unsafe"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"lab-monitor/internal/matcher"
	"lab-monitor/internal/protocol"
	"lab-monitor/internal/service/core"
	"lab-monitor/internal/service/netguard"
	"lab-monitor/internal/service/pipe"
	"lab-monitor/internal/service/printmon"
	"lab-monitor/internal/service/proc"
	"lab-monitor/internal/service/office"
	"lab-monitor/internal/service/srp"
	"lab-monitor/internal/service/screen"
	"lab-monitor/internal/service/userlock"
	"lab-monitor/internal/service/winsys"
)

// winActions are the real effects on the machine (T-12). Lock, message and
// maintenance are shown by the Shell from the snapshot, so they need no action here.
type winActions struct {
	kioskSID, shellPath string
}

func (a winActions) Lock(bool) error        { return nil }
func (a winActions) Message(string) error   { return nil }
func (a winActions) Maintenance(bool) error { return nil }
func (a winActions) Screenshot() (string, error) {
	return "", core.ErrNotImplemented // T-15
}

// Logoff closes every program of the kiosk user except the Shell and Windows' own helpers.
func (a winActions) Logoff(string) error {
	ps, err := proc.List(false)
	if err != nil {
		return err
	}
	for _, p := range ps {
		if p.UserSID != a.kioskSID || strings.EqualFold(p.Path, a.shellPath) || systemPath(p.Path) {
			continue
		}
		proc.Kill(p.PID)
	}
	// nothing of this user may remain for the next one (item 21)
	if prof := profilePath(a.kioskSID); prof != "" {
		time.Sleep(500 * time.Millisecond) // let killed programs release their files
		proc.CleanProfile(prof, filepath.Join(os.Getenv("SystemDrive")+`\`, "Users"))
	}
	return nil
}

func profilePath(sid string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+sid, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	p, _, err := k.GetStringValue("ProfileImagePath")
	if err != nil {
		return ""
	}
	return os.ExpandEnv(strings.ReplaceAll(p, "%SystemDrive%", os.Getenv("SystemDrive")))
}

func systemPath(p string) bool {
	n := matcher.NormalizePath(p)
	for _, r := range proc.SystemAllow {
		if strings.HasPrefix(n, r.Value) {
			return true
		}
	}
	return false
}

func (a winActions) Power(reboot bool) error {
	arg := "/s"
	if reboot {
		arg = "/r"
	}
	c := exec.Command("shutdown.exe", arg, "/t", "10", "/c", "Kiosk: requested by the administrator")
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return c.Run()
}

// ExitKiosk (F8 + exit password): open a normal desktop for the kiosk user.
func (a winActions) ExitKiosk() error {
	return proc.WinLauncher{}.Launch(filepath.Join(os.Getenv("SystemRoot"), "explorer.exe"), proc.KioskSession(a.kioskSID))
}

// fixupInstall finishes what an older updater couldn't: it copied every file of
// the package into the install folder by name. On x64 Windows the 64-bit
// service build replaces the running 32-bit one (the service then restarts
// into it), and the kiosk file browser moves to its own folder.
func fixupInstall(st *core.Station, installDir string) {
	if b := filepath.Join(installDir, "KosherExplorer.exe"); fileExists(b) {
		if d := core.ExplorerInstallDir(); d != "" {
			os.MkdirAll(d, 0o755)
			dst := filepath.Join(d, "KosherExplorer.exe")
			os.Remove(dst + ".old")
			os.Rename(dst, dst+".old") // a running copy can be renamed
			if err := os.Rename(b, dst); err != nil {
				os.Rename(dst+".old", dst)
				st.Log.Printf("move file browser: %v", err)
			}
		}
	}
	x := filepath.Join(installDir, "kiosk-service-x64.exe")
	if runtime.GOARCH != "386" || !winsys.X64OS() || !fileExists(x) {
		return
	}
	cur := filepath.Join(installDir, "kiosk-service.exe")
	os.Remove(cur + ".old")
	if err := os.Rename(cur, cur+".old"); err != nil {
		st.Log.Printf("switch to the 64-bit service: %v", err)
		return
	}
	if err := os.Rename(x, cur); err != nil {
		os.Rename(cur+".old", cur)
		st.Log.Printf("switch to the 64-bit service: %v", err)
		return
	}
	st.Log.Print("switched to the 64-bit service build: restarting")
	os.Exit(3) // the service manager starts the 64-bit build
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir() && fi.Size() > 0
}

func init() {
	core.Is64BitOS = winsys.X64OS // x64 Windows: the 64-bit service build belongs here (not ARM64)
}

// startHost runs process control, the watchdog and the Shell pipe (service mode only).
func startHost(ctx context.Context, st *core.Station, cfg core.Config) error {
	exe, _ := os.Executable()
	installDir := filepath.Dir(exe)
	fixupInstall(st, installDir)
	shellPath := filepath.Join(installDir, "kiosk-shell.exe")
	var sid string
	if cfg.KioskUser != "" {
		var err error
		if sid, err = netguard.LookupUserSID(cfg.KioskUser); err != nil {
			return fmt.Errorf("kiosk user: %w", err)
		}
	}
	st.Actions = winActions{kioskSID: sid, shellPath: shellPath}
	st.AppInstalled = core.FileInstalled
	// restart from the tray menu: exit after the reply; the service manager starts
	// it again (recovery: restart), and the watchdog brings the Shell back
	st.RestartService = func() {
		go func() {
			time.Sleep(1500 * time.Millisecond)
			st.Log.Print("restart requested from the tray menu")
			os.Exit(3)
		}()
	}
	st.Screen = &winScreen{exe: exe}
	st.LaunchElevated = proc.LaunchAsSystem

	l := &pipe.Listener{KioskSID: sid, ShellPath: shellPath, Policy: pipe.Policy{RequireShellImage: true},
		Backend: core.PipeBackend{S: st, Launcher: proc.WinLauncher{}},
		OnError: func(err error) { st.Log.Printf("pipe: %v", err) }}
	go func() {
		if err := l.Serve(ctx); err != nil {
			st.Log.Printf("pipe listener: %v", err)
		}
	}()
	if sid == "" {
		return nil
	}
	ul := &userlock.Guard{User: cfg.KioskUser, SID: sid, ShellPath: shellPath, Log: st.Log, Debug: cfg.Debug}
	var ulOK atomic.Bool
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			ulOK.Store(ul.Ensure())
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	prev := st.Integrity
	st.Integrity = func() protocol.Integrity {
		i := prev()
		i.GPOOK = ulOK.Load()
		var keep []string
		for _, u := range i.Unchecked {
			if u != "gpo" {
				keep = append(keep, u)
			}
		}
		i.Unchecked = keep
		return i
	}
	// boot / recovery / logon-screen hardening, re-applied every hour (not on a debug station)
	go func() {
		if cfg.Debug {
			st.Log.Print("DEBUG station: machine-wide hardening and autologon are off")
			return
		}
		if on, known := userlock.SecureBoot(); known && !on {
			st.ReportEvent("security", "critical", map[string]any{"kind": "secure_boot_off"})
		} else if !known {
			st.ReportEvent("security", "warning", map[string]any{"kind": "secure_boot_unknown"})
		}
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			if failed := userlock.EnsureBoot(); len(failed) > 0 {
				st.Log.Printf("boot hardening: %v", failed)
				st.ReportEvent("security", "warning", map[string]any{"kind": "boot_hardening_failed", "failed": failed})
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	go enforceLoop(ctx, st, sid, installDir)
	go srpLoop(ctx, st, sid)
	go watchdogLoop(ctx, st, sid, shellPath)
	go autostartLoop(ctx, st, sid)
	go printLoop(ctx, st, cfg.KioskUser)
	go explorerConfigLoop(ctx, st)
	return nil
}

// srpLoop keeps Windows' own prevention layer (switch "prevent_launch") for
// the kiosk user: on while the station is locked, off in maintenance, off when
// the switch is off or there is no usable policy.
func srpLoop(ctx context.Context, st *core.Station, sid string) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		p := st.Policy()
		maint := st.Snapshot().Maintenance
		// Office macros: by the policy (everyone / station / group / user); open in
		// maintenance; off when there is no usable policy
		macros := maint || (p != nil && st.PolicyUsable() && p.Features["office_macros"])
		if ch, err := office.Set(sid, macros); err != nil {
			st.Log.Printf("office macros: %v", err)
		} else if ch {
			st.Log.Printf("office macros allowed: %v", macros)
		}
		want := p != nil && st.PolicyUsable() && p.Features["prevent_launch"] && !maint
		if want {
			if wrote, err := srp.Apply(sid, srp.Rules(p.Apps.Apps)); err != nil {
				st.Log.Printf("prevention layer: %v", err)
			} else if wrote {
				st.Log.Print("prevention layer: on for the kiosk user")
			}
		} else if had, err := srp.Remove(sid); err != nil {
			st.Log.Printf("prevention layer: %v", err)
		} else if had {
			st.Log.Print("prevention layer: off")
		}
	}
}

func enforceLoop(ctx context.Context, st *core.Station, sid, installDir string) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var running proc.RunTracker // programs started / closed, for the station's activity log
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		sn := st.Snapshot()
		if !sn.Maintenance {
			// the maintenance ended (or never was): management tools opened with
			// SYSTEM rights from the tray close, with whatever they opened
			if n := proc.CloseSystemTools(); n > 0 {
				st.ReportEvent("security", "info", map[string]any{"kind": "admin_tools_closed", "count": n})
			}
		}
		profile := matcher.AppProfile{EnforceBlock: true} // fail-closed: no usable policy = only Windows + our Shell
		on := true
		if p := st.Policy(); p != nil && st.PolicyUsable() {
			profile = p.Apps
			on = p.Features["app_control"]
		}
		if sn.Session == nil {
			// nobody logged in: only the system programs (the desktop...) may run,
			// not even the programs open to everyone, until someone logs in
			profile = matcher.AppProfile{EnforceBlock: true, Apps: st.SystemRules()}
			on = true
		}
		wantHash := false
		for _, r := range profile.Apps {
			if r.Kind == matcher.KindHash || r.SHA256 != "" {
				wantHash = true
			}
		}
		ps, err := proc.List(wantHash)
		if err != nil {
			continue
		}
		killed := map[uint32]bool{}
		if on {
			for _, v := range proc.Scan(proc.ScanInput{Procs: ps, KioskSID: sid, Profile: profile, InstallDir: installDir, Paused: sn.Maintenance}) {
				if proc.Kill(v.Proc.PID) == nil {
					killed[v.Proc.PID] = true
					st.ReportEvent("app", "info", map[string]any{"app_name": filepath.Base(v.Proc.Path), "path": v.Proc.Path, "decision": "blocked", "reason": v.Reason})
				}
			}
		}
		var progs []string
		for _, p := range ps {
			if p.UserSID == sid && !killed[p.PID] && proc.IsProgram(p.Path, installDir) {
				progs = append(progs, p.Path)
			}
		}
		for _, c := range running.Update(progs, time.Now().Unix()) {
			ev := map[string]any{"app_name": c.Name, "path": c.Path, "decision": "started"}
			if !c.Started {
				ev["decision"], ev["seconds"] = "ended", c.Seconds
			}
			st.ReportEvent("app", "info", ev)
		}
	}
}

// explorerConfigLoop writes the kiosk file browser's settings from the panel.
// The folder is readable by users (the browser runs as the kiosk user) and
// writable only by SYSTEM and administrators.
func explorerConfigLoop(ctx context.Context, st *core.Station) {
	protect := func(dir string) {
		c := exec.Command("icacls.exe", dir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX")
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		c.Run()
	}
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		if wrote, err := st.SyncExplorerConfig(core.ExplorerConfigDir(), protect); err != nil {
			st.Log.Printf("explorer settings: %v", err)
		} else if wrote {
			st.Log.Print("explorer settings updated from the panel")
		}
		// the exit passwords' hashes for the kiosk screen: F8 works even with this service down
		if _, err := st.SyncExitCache(core.ExitCacheDir(), protect); err != nil {
			st.Log.Printf("exit cache: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// printLoop makes printing paid: the kiosk user's jobs are held until the
// server charged them (printmon). Free during maintenance (F8 / admin).
func printLoop(ctx context.Context, st *core.Station, kioskUser string) {
	m := &printmon.Monitor{Sp: printmon.Winspool{}, KioskUser: kioskUser, Done: &printmon.FileSet{Path: filepath.Join(st.Files().Dir, "print-done.json")},
		Charge: func(sheets int64, color bool, what string, started bool) (string, error) {
			r, err := st.ChargePrint(ctx, sheets, color, what, started)
			if err != nil {
				st.Log.Printf("print: %d sheets refused: %v", sheets, err)
			}
			return core.PrintNoticeX(sheets, core.PrintCharge(r), err, started), err
		},
		Notice: st.Notice,
		Free:   func() bool { return st.Snapshot().Maintenance }}
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := m.Step(time.Now()); err != nil {
			st.Log.Printf("print queues: %v", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(30 * time.Second): // spooler stopped: look again later
			}
		}
	}
}

// autostartLoop keeps the system programs (catalog kind "system") running in the
// kiosk session, before and after login. Not in maintenance (F8 / admin).
func autostartLoop(ctx context.Context, st *core.Station, sid string) {
	var a core.Autostarter
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if st.Snapshot().Maintenance {
			continue
		}
		sess := proc.KioskSession(sid)
		paths := st.AutostartPaths()
		if sess == 0 || len(paths) == 0 {
			continue
		}
		ps, err := proc.List(false)
		if err != nil {
			continue
		}
		running := func(path string) bool {
			for _, p := range ps {
				if p.UserSID == sid && strings.EqualFold(p.Path, path) {
					return true
				}
			}
			return false
		}
		for _, path := range a.Due(paths, running, time.Now().Unix()) {
			if err := (proc.WinLauncher{}).Launch(path, sess); err != nil {
				st.Log.Printf("autostart %s: %v", path, err)
			}
		}
	}
}

// isStaleShell: a kiosk screen running from an older file of the same install
// (renamed to .old by an update), not the current kiosk-shell.exe.
func isStaleShell(path, shellPath string) bool {
	if path == "" || strings.EqualFold(path, shellPath) {
		return false
	}
	return strings.EqualFold(filepath.Dir(path), filepath.Dir(shellPath)) &&
		strings.HasPrefix(strings.ToLower(filepath.Base(path)), "kiosk-shell")
}

func watchdogLoop(ctx context.Context, st *core.Station, sid, shellPath string) {
	var w proc.WatchdogState
	st.Files().LoadJSON("watchdog.json", &w)
	// right after the service starts (an update, a restart) the kiosk screen is
	// simply not running yet: start it without counting a crash or an alert
	started := time.Now()
	t := time.NewTicker(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		maint := st.Snapshot().Maintenance
		sess := proc.KioskSession(sid)
		if sess == 0 {
			continue // kiosk user not logged on yet (auto-logon in progress)
		}
		ps, err := proc.List(false)
		if err != nil {
			continue
		}
		alive, replaced := false, false
		for _, p := range ps {
			if p.UserSID != sid {
				continue
			}
			if strings.EqualFold(p.Path, shellPath) {
				alive = true
			} else if isStaleShell(p.Path, shellPath) {
				// a kiosk screen from before an update (its file is now kiosk-shell.exe.old):
				// the pipe does not accept it, so it would refuse every login. The new one starts below.
				proc.Kill(p.PID)
				st.Log.Printf("watchdog: closed an outdated kiosk screen (%s)", p.Path)
				replaced = true
			}
		}
		if alive {
			continue
		}
		if maint || replaced || time.Since(started) < 90*time.Second {
			// open for maintenance (F8 / panel), or the service has just started: the Shell stays hidden but must run, it
			// holds the tray icon that brings the lock back. Not counted as a crash.
			if err := (proc.WinLauncher{}).Launch(shellPath, sess); err != nil {
				st.Log.Printf("watchdog (maintenance) start shell: %v", err)
			}
			continue
		}
		act := w.Decide(time.Now().Unix())
		st.Files().SaveJSON("watchdog.json", w)
		st.ReportEvent("security", "warning", map[string]any{"kind": "shell_down", "action": act})
		switch act {
		case proc.ActRestart:
			if err := (proc.WinLauncher{}).Launch(shellPath, sess); err != nil {
				st.Log.Printf("watchdog restart: %v", err)
			}
		case proc.ActReboot:
			winActions{}.Power(true)
		case proc.ActQuarantine:
			st.LockLocal("העמדה בהסגר — פנו לאחראי")
			st.ReportEvent("security", "critical", map[string]any{"kind": "quarantine", "reason": "shell keeps crashing"})
			return
		}
	}
}

// startDevPipe serves the Shell pipe in a console run (development): the
// current user plays the kiosk user and any client image may call.
func startDevPipe(ctx context.Context, st *core.Station) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return
	}
	l := &pipe.Listener{KioskSID: tu.User.Sid.String(), Policy: pipe.Policy{RequireShellImage: false},
		Backend: core.PipeBackend{S: st}, OnError: func(err error) { st.Log.Printf("pipe: %v", err) }}
	go l.Serve(ctx)
	st.Log.Printf("DEV: shell pipe open for the current user")
}

// winScreen runs the screen-helper as SYSTEM in the active console session.
type winScreen struct {
	exe string
	mu  sync.Mutex
	h   *screen.Helper
	ses uint32
}

// kioskSession: the session of the kiosk Shell (the kiosk user) when it runs,
// else the console. ok=false: that session is not on any screen (another
// Windows user was switched to), so a capture would only be black.
func kioskSession() (sess uint32, ok bool) {
	sess = windows.WTSGetActiveConsoleSessionId()
	if ps, err := proc.List(false); err == nil {
		for _, p := range ps {
			if p.SessionID != 0 && strings.EqualFold(filepath.Base(p.Path), "kiosk-shell.exe") {
				sess = p.SessionID
				if p.SessionID == windows.WTSGetActiveConsoleSessionId() {
					break // the Shell on the screen wins over one in another session
				}
			}
		}
	}
	var info *windows.WTS_SESSION_INFO
	var n uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &info, &n); err != nil {
		return sess, true
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(info)))
	for _, si := range unsafe.Slice(info, n) {
		if si.SessionID == sess {
			return sess, si.State == windows.WTSActive
		}
	}
	return sess, true
}

var errSessionHidden = errors.New("משתמש הקיוסק לא מוצג כרגע על המסך (במחשב הזה מחובר עכשיו משתמש Windows אחר)")

func (w *winScreen) helper() (*screen.Helper, error) {
	sess, onScreen := kioskSession()
	if !onScreen {
		return nil, errSessionHidden
	}
	if w.h != nil && w.ses == sess {
		return w.h, nil
	}
	if w.h != nil {
		w.h.Close()
		w.h = nil
	}
	h, err := screen.StartHelper(w.exe, sess)
	if err != nil {
		return nil, err
	}
	w.h, w.ses = h, sess
	return h, nil
}

func (w *winScreen) Frame(maxW, q int) ([]byte, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	h, err := w.helper()
	if err != nil {
		return nil, err
	}
	b, err := h.Frame(maxW, q)
	var ce *screen.CaptureError
	if errors.As(err, &ce) {
		return nil, err // the helper is fine; the screen could not be captured this time
	}
	if err != nil { // helper died (session switch, crash): start a new one next time
		h.Close()
		w.h = nil
	}
	return b, err
}

func (w *winScreen) LockInput(seconds int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	h, err := w.helper()
	if err != nil {
		return err
	}
	return h.LockInput(seconds)
}

func (w *winScreen) Input(in screen.Input) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	h, err := w.helper()
	if err != nil {
		return err
	}
	return h.Input(in)
}

func screenHelperMain() error { return screen.RunHelper(os.Stdin, os.Stdout) }
