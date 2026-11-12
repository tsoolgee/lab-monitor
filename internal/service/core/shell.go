package core

import (
	"os"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"lab-monitor/internal/matcher"
	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/passwd"
	"lab-monitor/internal/service/pipe"
)

// Launcher starts a program as the kiosk user in the given Windows session
// (CreateProcessAsUser on Windows, T-12).
type Launcher interface {
	Launch(path string, sessionID uint32) error
}

// ExitMaintenanceMinutes: after a successful F8 exit the station stays in local
// maintenance (no app enforcement, no logins) for this long.
const ExitMaintenanceMinutes = 30

// --- change notification for the Shell's "watch" ---

func (s *Station) bump() {
	s.mu.Lock()
	s.version++
	ch := s.notify
	s.notify = make(chan struct{})
	s.mu.Unlock()
	if ch != nil {
		close(ch)
	}
}

// Watch blocks until the snapshot version differs from v, or ctx ends.
func (s *Station) Watch(ctx context.Context, v int64) (any, int64) {
	for {
		s.mu.Lock()
		if s.notify == nil {
			s.notify = make(chan struct{})
		}
		cur, ch := s.version, s.notify
		s.mu.Unlock()
		if cur != v {
			return s.Snapshot(), cur
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return s.Snapshot(), cur
		}
	}
}

// --- local exit password set at installation ---

// SetLocalExitPassword stores the exit password chosen during installation
// (hash only). It is synced to the server like any local change; the newest wins.
func (s *Station) SetLocalExitPassword(pw string) error {
	if utf8.RuneCountInString(pw) < 6 {
		return errors.New("password_too_short")
	}
	h, err := passwd.Hash(pw, ExitHashParams)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.p.PendingExit = &protocol.ExitPassword{Hash: h, SetAt: s.Now().Unix()}
	s.saveLocked()
	s.mu.Unlock()
	return nil
}

// --- launcher ---

// App is one entry of the Shell's launcher.
type App struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path"`
}

func appID(path string) string {
	h := sha256.Sum256([]byte(matcher.NormalizePath(path)))
	return hex.EncodeToString(h[:6])
}

// LauncherApps lists the programs the policy allows by full path (".exe" entries).
func (s *Station) LauncherApps() []App {
	p := s.Policy()
	out := []App{}
	if p == nil {
		return out
	}
	seen := map[string]bool{}
	for _, r := range p.Apps.Apps {
		// system programs start by themselves and are never in the menu; programs
		// not installed on this PC are left out (a preset lists several folders)
		if r.System || r.Kind != matcher.KindPath || !strings.HasSuffix(strings.ToLower(r.Value), ".exe") || !s.installed(r.Value) {
			continue
		}
		name := r.AppName
		if name == "" {
			name = strings.TrimSuffix(filepath.Base(r.Value), filepath.Ext(r.Value))
		}
		if seen[strings.ToLower(name)] {
			continue // the same program in two folders (32/64-bit): once in the menu
		}
		seen[strings.ToLower(name)] = true
		out = append(out, App{ID: appID(r.Value), Name: name, Path: r.Value})
	}
	return out
}

// --- pipe.Backend adapter ---

// PipeBackend adapts the Station to the Shell pipe.
type PipeBackend struct {
	S        *Station
	Launcher Launcher
}

func (b PipeBackend) Snapshot() (any, int64) {
	b.S.mu.Lock()
	v := b.S.version
	b.S.mu.Unlock()
	return b.S.Snapshot(), v
}

func (b PipeBackend) Watch(ctx context.Context, v int64) (any, int64) { return b.S.Watch(ctx, v) }

func (b PipeBackend) Login(ctx context.Context, nid, pw string, force bool) (any, error) {
	r, err := b.S.Login(ctx, nid, pw, force)
	if err != nil {
		return nil, err // RemoteError keeps its code + detail for the Shell
	}
	return r, nil
}

func (b PipeBackend) Enter(ctx context.Context) error { return b.S.Enter(ctx) }

func (b PipeBackend) Personal(ctx context.Context) (any, error) { return b.S.Personal(ctx) }

func (b PipeBackend) Logout(ctx context.Context) error { return b.S.Logout(ctx) }

func (b PipeBackend) ExitKiosk(pw string) error { return b.S.ExitKiosk(pw) }

func (b PipeBackend) ChangeExitPassword(old, n, by string) error {
	return b.S.ChangeExitPassword(old, n, by)
}

func (b PipeBackend) Apps() any { return b.S.LauncherApps() }

// ErrNotInMaintenance: restarting the software is only offered while the kiosk is open.
var ErrNotInMaintenance = errors.New("not_in_maintenance")

// RestartService restarts the station service (tray menu, maintenance only).
func (b PipeBackend) RestartService() error {
	if !b.S.Snapshot().Maintenance {
		return ErrNotInMaintenance
	}
	if b.S.RestartService == nil {
		return ErrNotImplemented
	}
	b.S.event("security", "info", map[string]any{"kind": "service_restart"})
	b.S.RestartService()
	return nil
}

// VerifyPassword checks the management (exit) password: the server one or the
// local one. The kiosk file browser uses it for its local settings.
func (b PipeBackend) VerifyPassword(pw string) error { return b.S.VerifyExit(pw) }

// Relock ends the maintenance (the tray icon "החזרת הנעילה").
func (b PipeBackend) Relock() error { return b.S.Relock() }

// ErrBadSheets: self-charge for 1-500 pages.
var ErrBadSheets = errors.New("bad_sheets")

// SelfPrint: the logged-in user charges themself for pages printed elsewhere
// (a printer that is not on this station). Same price and debt limit as a
// print from the station; in the user's history and the panel's log.
func (b PipeBackend) SelfPrint(sheets int64, color bool) (any, error) {
	if sheets < 1 || sheets > 500 {
		return nil, ErrBadSheets
	}
	r, err := b.S.ChargePrint(context.Background(), sheets, color, "חיוב עצמי באזור האישי", false)
	if err != nil {
		var re *RemoteError
		if errors.As(err, &re) {
			return nil, errors.New(re.Code)
		}
		return nil, err
	}
	return r, nil
}

// SetAutoUpdate: the logged-in kiosk admin sets this station's automatic update (kept on the server).
func (b PipeBackend) SetAutoUpdate(mode string) error { return b.S.SetAutoUpdate(mode) }

// AdminExit: the logged-in kiosk admin leaves the kiosk.
func (b PipeBackend) AdminExit() error { return b.S.AdminExit() }

// Log: a line from the kiosk screen for shell.log.
func (b PipeBackend) Log(text string) error { return b.S.ShellLog(text) }

// AdminTools the tray may open during maintenance, with the service's rights
// (no Windows administrator password). Fixed programs only, never a path from the caller.
var AdminTools = map[string]struct{ File, Args string }{
	"local_admin":       {File: "kiosk-local-admin.exe"},
	"explorer_settings": {File: "KosherExplorer.exe", Args: "--settings"},
}

// AdminTool opens a management tool on the caller's screen (maintenance only:
// the exit password, or a kiosk admin, already opened the station).
func (b PipeBackend) AdminTool(name string, c pipe.ClientInfo) error {
	t, ok := AdminTools[name]
	if !ok {
		return errors.New("bad_request")
	}
	if !b.S.Snapshot().Maintenance {
		return ErrNotInMaintenance
	}
	if b.S.LaunchElevated == nil {
		return ErrNotImplemented
	}
	exe := filepath.Join(b.S.InstallDir, t.File)
	if name == "explorer_settings" {
		if d := ExplorerInstallDir(); d != "" {
			exe = filepath.Join(d, t.File)
		}
	}
	if _, err := os.Stat(exe); err != nil {
		return errors.New("not_installed")
	}
	b.S.event("security", "info", map[string]any{"kind": "admin_tool", "tool": name})
	return b.S.LaunchElevated(exe, t.Args, c.SessionID)
}

// SetBarPos remembers where the session bar was left (the next user gets it there).
func (b PipeBackend) SetBarPos(x, y int) error {
	if x < -10000 || x > 20000 || y < -10000 || y > 20000 {
		return errors.New("bad_request")
	}
	b.S.mu.Lock()
	b.S.p.BarPos = &BarPos{X: x, Y: y}
	b.S.saveLocked()
	b.S.mu.Unlock()
	return nil
}

// ErrBadReply: an empty or too long chat reply.
var ErrBadReply = errors.New("bad_text")

// Reply sends the user's answer to the administrator (chat thread in the panel).
func (b PipeBackend) Reply(text string) error {
	text = strings.TrimSpace(text)
	if text == "" || len([]rune(text)) > 500 {
		return ErrBadReply
	}
	b.S.mu.Lock()
	online := b.S.link != nil && b.S.connected
	b.S.mu.Unlock()
	if !online {
		return ErrOffline
	}
	b.S.event("chat", "info", map[string]any{"text": text})
	return nil
}

var ErrAppNotAllowed = errors.New("app_not_allowed")

// Launch starts an allowed app in the caller's session, as the kiosk user.
func (b PipeBackend) Launch(id string, c pipe.ClientInfo) error {
	sn := b.S.Snapshot()
	if sn.Session == nil || sn.Session.Lobby || sn.Locked {
		return errors.New("no_session")
	}
	p := b.S.Policy()
	if p == nil || !b.S.PolicyUsable() {
		return ErrAppNotAllowed
	}
	for _, a := range b.S.LauncherApps() {
		if a.ID != id {
			continue
		}
		// the same engine that kills processes decides here (always_block, user-writable dirs)
		h, _ := sha256File(a.Path) // pinned catalog apps must match their hash
		if d, _ := matcher.Decide(matcher.ProcInfo{Path: a.Path, FileName: filepath.Base(a.Path), SHA256: h}, p.Apps, nil, nil); d != matcher.Allowed {
			return ErrAppNotAllowed
		}
		if b.Launcher == nil {
			return ErrNotImplemented
		}
		if err := b.Launcher.Launch(a.Path, c.SessionID); err != nil {
			return errors.New("launch_failed")
		}
		return nil
	}
	return ErrAppNotAllowed
}

// LockLocal locks the station from inside the service (watchdog quarantine).
// Only an admin UnlockStation command from the server releases it.
func (s *Station) LockLocal(message string) {
	s.mu.Lock()
	s.p.Locked = true
	s.p.LockMessage = message
	s.saveLocked()
	s.mu.Unlock()
	s.endSession("policy_violation")
	s.changed()
}

// Files exposes the data folder (for modules that persist their own state).
func (s *Station) Files() Files { return s.files }

// SaveJSON / LoadJSON persist module state next to the station state.
func (f Files) SaveJSON(name string, v any) error { return f.writeJSON(name, v) }
func (f Files) LoadJSON(name string, v any) error { return f.readJSON(name, v) }
