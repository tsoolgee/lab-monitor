package core

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"sync"
	"time"
	"unicode/utf8"

	"lab-monitor/internal/pki"
	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/passwd"
)

// Actions are what the service does to the machine. T-12/T-15 implement them;
// a nil method result of ErrNotImplemented is reported to the server as failed.
type Actions interface {
	Lock(locked bool) error      // show/hide the lock screen (admin lock)
	Logoff(reason string) error  // end the Windows session of the kiosk user
	Message(text string) error   // show a message on the station
	Power(reboot bool) error     // reboot or shut down
	Maintenance(on bool) error   // admin maintenance mode
	Screenshot() (string, error) // returns a reference to the uploaded image
	ExitKiosk() error            // break-glass: leave the kiosk to the Windows desktop
}

var ErrNotImplemented = errors.New("not_implemented")

// NopActions implements nothing (tests, early development).
type NopActions struct{}

func (NopActions) Lock(bool) error             { return nil }
func (NopActions) Logoff(string) error         { return nil }
func (NopActions) Message(string) error        { return ErrNotImplemented }
func (NopActions) Power(bool) error            { return ErrNotImplemented }
func (NopActions) Maintenance(bool) error      { return nil }
func (NopActions) Screenshot() (string, error) { return "", ErrNotImplemented }
func (NopActions) ExitKiosk() error            { return nil }

// IntegrityFunc reports the station's self-checks for every heartbeat.
type IntegrityFunc func() protocol.Integrity

// DefaultIntegrity reports every check as not implemented yet (honest, not "ok").
func DefaultIntegrity() protocol.Integrity {
	return protocol.Integrity{Unchecked: []string{"service_hash", "shell_hash", "firewall", "proxy", "gpo"}}
}

// Mode of the station.
const (
	ModeOnline  = "online"
	ModeOffline = "offline"
)

// Session as the station sees it.
type Session struct {
	ID          string `json:"id"`
	UserID      int64  `json:"user_id"`
	DisplayName string `json:"display_name"`
	Lobby       bool   `json:"lobby"`
	AllowedSec  int64  `json:"allowed_sec"` // from the last server tick
	AllowedAt   int64  `json:"allowed_at"`  // unix time of that tick
	Closing     bool   `json:"closing,omitempty"` // the end is the closing time (the Shell's warning text)
	KioskAdmin  bool   `json:"kiosk_admin,omitempty"` // this user may leave the kiosk (from the server's login answer)
	OfflineFrom int64  `json:"offline_from,omitempty"`
}

// Remaining seconds at now.
func (s *Session) Remaining(now int64) int64 {
	if s.Lobby {
		return s.AllowedSec
	}
	return max(0, s.AllowedSec-(now-s.AllowedAt))
}

// persisted is everything that must survive a service restart.
type persisted struct {
	Policy      *protocol.Signed       `json:"policy,omitempty"`
	PolicyVer   int64                  `json:"policy_version"`
	PendingExit *protocol.ExitPassword `json:"pending_exit,omitempty"`
	Session     *Session               `json:"session,omitempty"`
	// offline usage still to report: session id -> seconds
	OfflineUsage map[string]int64 `json:"offline_usage,omitempty"`
	Seen         map[string]int64 `json:"seen_commands,omitempty"` // command id -> expires_at
	Locked       bool             `json:"locked"`
	LockMessage  string           `json:"lock_message,omitempty"` // why the station itself locked (quarantine)
	NetReboots   []int64          `json:"net_reboots,omitempty"`  // times of reboots for lost network (last 24 h)
	// DeferredUpdate: an "at restart" update (from a signed command) waiting for the next start
	DeferredUpdate   *protocol.UpdateParams `json:"deferred_update,omitempty"`
	NetRebootWaiting bool                   `json:"net_reboot_waiting,omitempty"` // rebooted for lost network, not connected since
	MaintUntil       int64                  `json:"maintenance_until,omitempty"`
	BarPos           *BarPos                `json:"bar_pos,omitempty"` // where users left the session bar
}

// BarPos is the session bar's place on the screen (pixels), kept for the next user.
type BarPos struct {
	X int `json:"x"`
	Y int `json:"y"`
}

// Snapshot is what the Shell shows (via the Pipe, T-12).
type Snapshot struct {
	StationID    string   `json:"station_id"`
	Mode         string   `json:"mode"`
	Locked       bool     `json:"locked"`
	LockMessage  string   `json:"lock_message,omitempty"` // shown on the lock screen (not the chat message)
	Maintenance  bool     `json:"maintenance"`
	CanLogin     bool     `json:"can_login"`
	ExitEnabled  bool     `json:"exit_enabled"`
	ShowID       bool     `json:"show_station_id"`
	Version      string   `json:"version,omitempty"` // this station's software version (shown on the screen)
	BarMode      string   `json:"bar_mode,omitempty"`
	InputLocked  int64    `json:"input_locked_until,omitempty"` // mouse and keyboard locked by the administrator until
	Updating     bool     `json:"updating,omitempty"`           // the station is updating: the screen says so
	InputLockRemote bool  `json:"input_locked_remote,omitempty"` // ...for as long as the administrator controls the station
	LoginTitle   string   `json:"login_title,omitempty"`
	// AutoUpdate: this station updates by itself; AutoUpdateMode: its own switch
	// on the server ("" = like all the stations | on | off). For a kiosk admin.
	AutoUpdate     bool   `json:"auto_update"`
	AutoUpdateMode string `json:"auto_update_mode,omitempty"`
	BarPos       *BarPos  `json:"bar_pos,omitempty"`
	Session      *Session `json:"session,omitempty"`
	Remaining    int64    `json:"remaining_sec"`
	Message      string   `json:"message,omitempty"`
	MessageID    int64    `json:"message_id,omitempty"`    // a new id for every message (the same text twice shows twice)
	MessageLocal bool     `json:"message_local,omitempty"` // a notice from the station itself (printing...), not the administrator
	// RemoteActive: an administrator is viewing (or controlling) this screen
	RemoteActive bool   `json:"remote_active"`
	RemoteLevel  string `json:"remote_level,omitempty"`
	RemoteLabel  string `json:"remote_label,omitempty"` // the administrator's name next to the mouse
	// Desktop: start the Windows desktop behind the kiosk screens (explorer is a
	// system program). FileExplorer: File Explorer windows are allowed.
	Desktop      bool `json:"desktop"`
	FileExplorer bool `json:"file_explorer"`
	// the admin panel, for the tray menu while the station is open for maintenance
	PanelLocal  string `json:"panel_local,omitempty"`
	PanelPublic string `json:"panel_public,omitempty"`
}

// Station is the running service core.
type Station struct {
	files     Files
	cfg       Config
	Actions   Actions
	Integrity IntegrityFunc
	Version   string
	// RestartService restarts the whole station service (set by the Windows host).
	RestartService func()
	// AppInstalled reports whether a program exists on this PC (nil = all do);
	// the menu and the autostart skip programs that aren't installed here.
	AppInstalled func(path string) bool
	Log          *log.Logger
	Now          func() time.Time
	// OnChange is called (without locks held) whenever the snapshot may have changed.
	OnChange func(Snapshot)
	// DisconnectTolerance: how long a lost connection is tolerated before the
	// fail mode applies (short network blips must not end sessions).
	DisconnectTolerance time.Duration

	mu           sync.Mutex
	p            persisted
	policy       *protocol.Policy
	keyring      protocol.Keyring
	keys         []string
	connected    bool
	lostAt       time.Time
	link         *link
	message      string
	messageID    int64
	messageLocal bool
	version      int64
	notify       chan struct{}
	remote       *remoteSession
	inputLockUntil int64 // the station's mouse and keyboard are locked until (unix)
	inputLockRemote string // locked "while I control": the remote session it ends with
	updating        bool   // an update is being downloaded / installed: the station is not usable
	// LaunchElevated starts a program with the service's rights in a session (the host sets it)
	LaunchElevated func(exe, args string, session uint32) error
	// Screen is set by the Windows host (screenshots + remote control).
	Screen Screen
	// InstallDir holds the executables an update replaces ("" = updates unsupported).
	InstallDir string
	// Restart ends the process after an update so the service manager starts the new exe.
	Restart func()
	started time.Time
}

// Open loads the identity and the persisted state. A cached policy is re-verified.
func Open(files Files) (*Station, error) {
	cfg, err := files.LoadConfig()
	if err != nil {
		return nil, err
	}
	_, _, keys, err := files.LoadIdentity()
	if err != nil {
		return nil, err
	}
	ring, err := pki.KeyringFrom(keys...)
	if err != nil {
		return nil, err
	}
	s := &Station{files: files, cfg: cfg, Actions: NopActions{}, Integrity: DefaultIntegrity, Version: "dev",
		Log: log.Default(), Now: time.Now, keyring: ring, keys: keys, DisconnectTolerance: 30 * time.Second,
		Restart: func() { os.Exit(3) }}
	if err := files.readJSON("state.json", &s.p); err != nil && !os.IsNotExist(err) {
		s.Log.Printf("state.json unreadable, starting clean: %v", err)
		s.p = persisted{}
	}
	if s.p.Policy != nil {
		// re-verify: a cached policy that was edited on disk is not trusted
		if pol, err := protocol.VerifyPolicy(ring, *s.p.Policy, cfg.StationID, s.p.PolicyVer-1); err == nil && pol.Version == s.p.PolicyVer {
			s.policy = &pol
		} else {
			s.Log.Printf("cached policy rejected: %v", err)
			s.p.Policy = nil
		}
	}
	s.lostAt = s.Now() // not connected yet
	s.started = s.Now()
	return s, nil
}

func (s *Station) saveLocked() {
	if err := s.files.writeJSON("state.json", s.p); err != nil {
		s.Log.Printf("save state: %v", err)
	}
}

// StationID returns the configured ID.
func (s *Station) StationID() string { return s.cfg.StationID }

func (s *Station) snapshotLocked() Snapshot {
	now := s.Now().Unix()
	sn := Snapshot{StationID: s.cfg.StationID, Mode: ModeOffline, Locked: s.p.Locked, LockMessage: s.p.LockMessage,
		Maintenance: s.p.MaintUntil > now, Message: s.message, MessageID: s.messageID, MessageLocal: s.messageLocal, ShowID: true, Version: s.Version}
	if s.connected {
		sn.Mode = ModeOnline
	}
	if s.policy != nil {
		if v, ok := s.policy.Features["station_id_on_lock"]; ok {
			sn.ShowID = v
		}
		sn.Desktop, sn.FileExplorer = explorerFlags(s.policy.Apps.Apps)
		sn.PanelPublic = s.policy.PanelURL
		sn.BarMode = s.policy.BarMode
		sn.LoginTitle = s.policy.LoginTitle
		sn.AutoUpdate, sn.AutoUpdateMode = s.policy.AutoUpdate, s.policy.AutoUpdateMode
	}
	sn.BarPos = s.p.BarPos
	if s.inputLockUntil > now {
		sn.InputLocked = s.inputLockUntil
		sn.InputLockRemote = s.inputLockRemote != ""
	}
	sn.CanLogin = s.connected && !s.p.Locked && s.p.Session == nil && !s.updating
	sn.Updating = s.updating
	sv, lc := s.exitLocked()
	sn.ExitEnabled = sv != nil || lc != nil
	if s.remote != nil && !s.remote.silent {
		sn.RemoteActive, sn.RemoteLevel, sn.RemoteLabel = true, s.remote.level, s.remote.label
	}
	if s.cfg.Server != "" {
		sn.PanelLocal = "https://" + s.cfg.Server + "/"
	}
	if s.p.Session != nil {
		c := *s.p.Session
		sn.Session = &c
		sn.Remaining = c.Remaining(now)
	}
	return sn
}

// Snapshot returns the current state.
func (s *Station) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotLocked()
}

func (s *Station) changed() {
	s.bump()
	if s.OnChange != nil {
		s.OnChange(s.Snapshot())
	}
}

// Policy returns the current verified policy (nil = none yet).
func (s *Station) Policy() *protocol.Policy {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.policy == nil {
		return nil
	}
	p := *s.policy
	return &p
}

// PolicyUsable reports whether enforcement may rely on the cached policy now (FR-E3).
func (s *Station) PolicyUsable() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policy != nil && s.policy.Valid(s.Now())
}

// applyPolicy verifies and caches a signed policy from the server.
func (s *Station) applyPolicy(sg protocol.Signed) error {
	s.mu.Lock()
	pol, err := protocol.VerifyPolicy(s.keyring, sg, s.cfg.StationID, s.p.PolicyVer)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.policy, s.p.Policy, s.p.PolicyVer = &pol, &sg, pol.Version
	// a pending local exit-password change is confirmed once the server's is at least as new
	if s.p.PendingExit != nil && pol.LocalExitPassword != nil && pol.LocalExitPassword.SetAt >= s.p.PendingExit.SetAt {
		s.p.PendingExit = nil
	}
	s.saveLocked()
	s.mu.Unlock()
	s.changed()
	return nil
}

// ---- exit password ----

// exitLocked returns the two exit passwords that work in parallel: the server
// one, and the local one (the newer of the server's copy and a change not synced yet).
func (s *Station) exitLocked() (server, local *protocol.ExitPassword) {
	var fromPolicy *protocol.ExitPassword
	if s.policy != nil {
		server, fromPolicy = s.policy.ExitPassword, s.policy.LocalExitPassword
	}
	return server, protocol.NewerExit(fromPolicy, s.p.PendingExit)
}

var ErrExitDisabled = errors.New("exit_disabled")
var ErrBadExitPassword = errors.New("bad_exit_password")

// VerifyExit checks the exit password (in the service, never in the Shell).
func (s *Station) VerifyExit(pw string) error {
	s.mu.Lock()
	server, local := s.exitLocked()
	s.mu.Unlock()
	if server == nil && local == nil {
		return ErrExitDisabled
	}
	for _, ep := range []*protocol.ExitPassword{server, local} {
		if ep != nil && passwd.Verify(pw, ep.Hash) {
			return nil
		}
	}
	return ErrBadExitPassword
}

// ExitKiosk verifies the password and leaves the kiosk (audited on the server).
func (s *Station) ExitKiosk(pw string) error {
	if err := s.VerifyExit(pw); err != nil {
		s.event("security", "warning", map[string]any{"kind": "exit_failed"})
		return err
	}
	s.event("security", "warning", map[string]any{"kind": "kiosk_exit"})
	// local maintenance: app enforcement pauses and no one can log in meanwhile
	s.mu.Lock()
	s.p.MaintUntil = s.Now().Unix() + ExitMaintenanceMinutes*60
	s.saveLocked()
	s.mu.Unlock()
	s.endSession("kiosk_exit")
	s.changed()
	return s.Actions.ExitKiosk()
}

// ErrNotKioskAdmin: leaving the kiosk without the password needs a logged-in kiosk admin.
var ErrNotKioskAdmin = errors.New("forbidden")

// AdminExit: a user the server marked as kiosk admin leaves the kiosk (no
// password: the server already checked who they are). Same as the F8 exit.
func (s *Station) AdminExit() error {
	s.mu.Lock()
	sess := s.p.Session
	s.mu.Unlock()
	if sess == nil || !sess.KioskAdmin {
		return ErrNotKioskAdmin
	}
	s.event("security", "warning", map[string]any{"kind": "kiosk_exit", "by_user": sess.UserID, "name": sess.DisplayName})
	s.mu.Lock()
	s.p.MaintUntil = s.Now().Unix() + ExitMaintenanceMinutes*60
	s.saveLocked()
	s.mu.Unlock()
	s.endSession("kiosk_exit")
	s.changed()
	return s.Actions.ExitKiosk()
}

// SetAutoUpdate: the logged-in kiosk admin turns this station's automatic
// update on/off ("" = like all the stations). It is stored on the server, per
// station (the server checks the user again), so the panel sees it and can
// set it back; the new policy brings it back here.
func (s *Station) SetAutoUpdate(mode string) error {
	s.mu.Lock()
	sess, l := s.p.Session, s.link
	s.mu.Unlock()
	if sess == nil || !sess.KioskAdmin {
		return ErrNotKioskAdmin
	}
	if mode != "" && mode != "on" && mode != "off" {
		return errors.New("bad_request")
	}
	if l == nil {
		return ErrOffline
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := l.request(ctx, protocol.MsgAutoUpdate, protocol.AutoUpdateBody{Mode: mode}); err != nil {
		var re *RemoteError
		if errors.As(err, &re) {
			return errors.New(re.Code)
		}
		return err
	}
	s.event("security", "info", map[string]any{"kind": "auto_update_set", "mode": mode, "by_user": sess.UserID, "name": sess.DisplayName})
	return nil
}

// Relock ends a maintenance (F8 exit or from the panel) right away: the kiosk
// screen comes back and programs that aren't allowed are closed again.
// Anyone at the station may do it: it only locks.
func (s *Station) Relock() error {
	s.mu.Lock()
	was := s.p.MaintUntil > s.Now().Unix()
	s.p.MaintUntil = 0
	s.saveLocked()
	s.mu.Unlock()
	if was {
		s.event("security", "info", map[string]any{"kind": "kiosk_relock"})
	}
	s.changed()
	return s.Actions.Maintenance(false)
}

// ExitHashParams for local changes (tests lower it).
var ExitHashParams = passwd.Strong

// ChangeExitPassword changes the exit password locally (local admin tool, T-14).
// It works offline too: the change is kept and sent when the server is reachable.
func (s *Station) ChangeExitPassword(old, newPw, by string) error {
	if err := s.VerifyExit(old); err != nil {
		return err
	}
	if utf8.RuneCountInString(newPw) < 6 {
		return errors.New("password_too_short")
	}
	h, err := passwd.Hash(newPw, ExitHashParams)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.p.PendingExit = &protocol.ExitPassword{Hash: h, SetAt: s.Now().Unix()}
	s.saveLocked()
	l := s.link
	s.mu.Unlock()
	if l != nil {
		go s.pushExit(context.Background(), by)
	}
	s.changed()
	return nil
}

func (s *Station) pushExit(ctx context.Context, by string) {
	s.mu.Lock()
	pe, l := s.p.PendingExit, s.link
	s.mu.Unlock()
	if pe == nil || l == nil {
		return
	}
	_, err := l.request(ctx, protocol.MsgExitPassword, protocol.ExitPasswordBody{Hash: pe.Hash, SetAt: pe.SetAt, SetBy: by})
	var re *RemoteError
	if errors.As(err, &re) && re.Code == "stale" {
		// an admin set a newer one; it arrives with the next policy
		s.mu.Lock()
		if s.p.PendingExit == pe {
			s.p.PendingExit = nil
			s.saveLocked()
		}
		s.mu.Unlock()
	} else if err != nil {
		s.Log.Printf("exit password sync: %v", err)
	}
}

// ---- sessions ----

// RemoteError is an error code returned by the server.
type RemoteError struct {
	Code        string
	Station     string // already_logged_in: the other station
	CanTakeover bool
}

// Detail is passed to the Shell with the error code (see pipe.Response).
func (e *RemoteError) Detail() map[string]any {
	if e.Station == "" {
		return nil
	}
	return map[string]any{"station": e.Station, "can_takeover": e.CanTakeover}
}

func (e *RemoteError) Error() string { return e.Code }

var ErrOffline = errors.New("offline")
var ErrBusy = errors.New("station_busy")
var ErrLocked = errors.New("station_locked")

// LoginResult mirrors the server's reply.
type LoginResult struct {
	SessionID   string          `json:"session_id"`
	UserID      int64           `json:"user_id"`
	DisplayName string          `json:"display_name"`
	Lobby       bool            `json:"lobby"`
	AllowedSec  int64           `json:"allowed_sec"`
	Closing     bool            `json:"closing,omitempty"`
	KioskAdmin  bool            `json:"kiosk_admin,omitempty"`
	TimeSec     int64           `json:"time_sec"`
	CreditAg    int64           `json:"credit_agorot"`
	Quotas      json.RawMessage `json:"quotas,omitempty"`
}

// ErrUpdating: no login while the station installs an update.
var ErrUpdating = errors.New("updating")

// Login sends the credentials to the server; only the server decides (FR-K3).
func (s *Station) Login(ctx context.Context, nationalID, password string, force bool) (LoginResult, error) {
	s.mu.Lock()
	l := s.link
	switch {
	case l == nil || !s.connected:
		s.mu.Unlock()
		return LoginResult{}, ErrOffline
	case s.p.Locked || s.p.MaintUntil > s.Now().Unix():
		s.mu.Unlock()
		return LoginResult{}, ErrLocked
	case s.updating:
		s.mu.Unlock()
		return LoginResult{}, ErrUpdating
	case s.p.Session != nil:
		s.mu.Unlock()
		return LoginResult{}, ErrBusy
	}
	s.mu.Unlock()
	raw, err := l.request(ctx, protocol.MsgLogin, protocol.LoginBody{NationalID: nationalID, Password: password, Force: force})
	if err != nil {
		return LoginResult{}, err
	}
	var r LoginResult
	if err := json.Unmarshal(raw, &r); err != nil {
		return LoginResult{}, err
	}
	s.mu.Lock()
	s.message, s.messageLocal = "", false // a new user starts without old messages
	s.p.Session = &Session{ID: r.SessionID, UserID: r.UserID, DisplayName: r.DisplayName, Lobby: r.Lobby,
		AllowedSec: r.AllowedSec, AllowedAt: s.Now().Unix(), Closing: r.Closing, KioskAdmin: r.KioskAdmin}
	s.saveLocked()
	s.mu.Unlock()
	s.changed()
	return r, nil
}

// Enter leaves the personal area and starts the billed session.
func (s *Station) Enter(ctx context.Context) error {
	s.mu.Lock()
	sess, l := s.p.Session, s.link
	s.mu.Unlock()
	if sess == nil {
		return errors.New("no_session")
	}
	if l == nil {
		return ErrOffline
	}
	raw, err := l.request(ctx, protocol.MsgEnter, protocol.SessionRef{SessionID: sess.ID})
	if err != nil {
		return err
	}
	var t protocol.TickBody
	json.Unmarshal(raw, &t)
	t.SessionID = sess.ID
	s.mu.Lock()
	if s.p.Session != nil && s.p.Session.ID == sess.ID {
		s.p.Session.Lobby = false
	}
	s.mu.Unlock()
	s.applyTick(t)
	return nil
}

// Personal returns the personal-area data from the server.
func (s *Station) Personal(ctx context.Context) (json.RawMessage, error) {
	s.mu.Lock()
	sess, l := s.p.Session, s.link
	s.mu.Unlock()
	if sess == nil {
		return nil, errors.New("no_session")
	}
	if l == nil {
		return nil, ErrOffline
	}
	return l.request(ctx, protocol.MsgPersonal, protocol.SessionRef{SessionID: sess.ID})
}

// Logout ends the session (user pressed "exit"). Works offline too: the session
// is closed locally and the server closes its side from the missing heartbeats.
func (s *Station) Logout(ctx context.Context) error {
	s.mu.Lock()
	sess, l := s.p.Session, s.link
	s.mu.Unlock()
	if sess == nil {
		return nil
	}
	if l != nil {
		if _, err := l.request(ctx, protocol.MsgLogout, protocol.LogoutBody{SessionID: sess.ID, Reason: "logout"}); err != nil {
			s.Log.Printf("logout report: %v", err)
		}
	}
	s.endSession("logout")
	return nil
}

// endSession clears the local session, records offline usage, and logs the user off.
func (s *Station) endSession(reason string) {
	s.mu.Lock()
	sess := s.p.Session
	if sess == nil {
		s.mu.Unlock()
		return
	}
	s.message, s.messageLocal = "", false // the next user must not see it
	if sess.OfflineFrom > 0 && !sess.Lobby {
		used := s.Now().Unix() - sess.OfflineFrom
		if used > 0 {
			if s.p.OfflineUsage == nil {
				s.p.OfflineUsage = map[string]int64{}
			}
			s.p.OfflineUsage[sess.ID] += used
		}
	}
	s.p.Session = nil
	s.saveLocked()
	s.mu.Unlock()
	if err := s.Actions.Logoff(reason); err != nil {
		s.Log.Printf("logoff: %v", err)
	}
	s.changed()
}

// applyTick updates the authoritative timer from the server.
func (s *Station) applyTick(t protocol.TickBody) {
	s.mu.Lock()
	sess := s.p.Session
	if sess == nil || sess.ID != t.SessionID {
		s.mu.Unlock()
		return
	}
	if t.Ended {
		s.mu.Unlock()
		s.endSession(t.EndReason)
		return
	}
	if t.AllowedSec >= 0 {
		sess.AllowedSec, sess.AllowedAt = t.AllowedSec, s.Now().Unix()
		sess.Closing = t.Closing
	}
	s.saveLocked()
	s.mu.Unlock()
	s.changed()
}

// Tick is the 1-second local clock: it ends sessions whose time ran out and
// applies the fail mode while the server is unreachable (FR-E3, FR-K5).
func (s *Station) Tick() {
	s.checkNetLoss()
	now := s.Now()
	s.mu.Lock()
	sess := s.p.Session
	maintEnded := false
	if s.p.MaintUntil > 0 && s.p.MaintUntil <= now.Unix() {
		s.p.MaintUntil = 0
		s.saveLocked()
		maintEnded = true
		go s.Actions.Maintenance(false)
	}
	if sess == nil {
		s.mu.Unlock()
		if maintEnded {
			s.changed() // the Shell shows the kiosk again right away
		}
		return
	}
	offline := !s.connected && now.Sub(s.lostAt) > s.DisconnectTolerance
	failMode := protocol.FailLock
	if s.policy != nil {
		failMode = s.policy.FailMode
	}
	end := ""
	switch {
	case offline && (failMode != protocol.FailGrace || sess.Lobby):
		end = "station_offline" // LOCK: never keep a session without the server
	case !sess.Lobby && sess.Remaining(now.Unix()) <= 0:
		end = "time_expired"
		if sess.Closing {
			end = "closing_hours"
		}
	}
	if offline && sess.OfflineFrom == 0 {
		// usage is counted from the last moment the server saw us
		sess.OfflineFrom = s.lostAt.Unix()
		s.saveLocked()
	}
	s.mu.Unlock()
	if end != "" {
		s.endSession(end)
	} else {
		s.changed()
	}
}

// ---- commands ----

func (s *Station) seen(id string, exp int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now().Unix()
	if s.p.Seen == nil {
		s.p.Seen = map[string]int64{}
	}
	for k, e := range s.p.Seen {
		if e < now {
			delete(s.p.Seen, k)
		}
	}
	if _, dup := s.p.Seen[id]; dup {
		return true
	}
	s.p.Seen[id] = exp
	s.saveLocked()
	return false
}

// execute runs a verified command and returns (ok, result).
func (s *Station) execute(c protocol.Command) (bool, string) {
	var p struct {
		Text    string `json:"text"`
		Minutes int64  `json:"minutes"`
	}
	if len(c.Params) > 0 {
		json.Unmarshal(c.Params, &p)
	}
	res := func(err error) (bool, string) {
		if err != nil {
			return false, err.Error()
		}
		return true, ""
	}
	switch c.Type {
	case protocol.CmdLockStation, protocol.CmdUnlockStation:
		lock := c.Type == protocol.CmdLockStation
		s.mu.Lock()
		s.p.Locked = lock
		if !lock {
			s.p.LockMessage = "" // unlock clears a quarantine reason
		}
		s.saveLocked()
		s.mu.Unlock()
		if lock {
			s.endSession("admin_forced")
		}
		s.changed()
		return res(s.Actions.Lock(lock))
	case protocol.CmdForceLogoff:
		s.endSession("admin_forced")
		return true, ""
	case protocol.CmdSyncPolicy:
		return true, "" // the server pushes the policy right after
	case protocol.CmdEnterMaintenance, protocol.CmdExitMaintenance:
		on := c.Type == protocol.CmdEnterMaintenance
		if p.Minutes <= 0 {
			p.Minutes = 60
		}
		s.mu.Lock()
		if on {
			s.p.MaintUntil = s.Now().Unix() + p.Minutes*60
		} else {
			s.p.MaintUntil = 0
		}
		s.saveLocked()
		s.mu.Unlock()
		if on {
			s.endSession("admin_forced")
		}
		s.changed()
		return res(s.Actions.Maintenance(on))
	case protocol.CmdSendMessage:
		if p.Text == "" || len(p.Text) > 2000 {
			return false, "bad_text"
		}
		s.mu.Lock()
		s.message = p.Text
		s.messageID++
		s.messageLocal = false
		s.mu.Unlock()
		s.changed()
		return res(s.Actions.Message(p.Text))
	case protocol.CmdRebootHost, protocol.CmdShutdownHost:
		s.endSession("admin_forced")
		return res(s.Actions.Power(c.Type == protocol.CmdRebootHost))
	case protocol.CmdScreenshot:
		return s.screenshot(c.ID)
	case protocol.CmdRunScript:
		return s.runScript(c.Params)
	case protocol.CmdListDir:
		return listDir(c.Params)
	case protocol.CmdLockInput:
		return s.lockInput(c.Params)
	case protocol.CmdGetLogs:
		return s.getLogs(c.ID, c.Params)
	case protocol.CmdUpdateAgent:
		var up protocol.UpdateParams
		if err := json.Unmarshal(c.Params, &up); err != nil {
			return false, "bad_params"
		}
		return s.applyUpdate(up)
	case protocol.CmdStartRemote, protocol.CmdStopRemote:
		var rp protocol.RemoteParams
		json.Unmarshal(c.Params, &rp)
		if c.Type == protocol.CmdStopRemote {
			s.stopRemote(rp.RemoteID)
			return true, "stopped"
		}
		return s.startRemote(rp)
	default:
		return false, ErrNotImplemented.Error()
	}
}

func (s *Station) event(kind, severity string, data map[string]any) {
	s.mu.Lock()
	l := s.link
	var uid int64
	if s.p.Session != nil {
		uid = s.p.Session.UserID
	}
	s.mu.Unlock()
	if l != nil {
		l.send(protocol.MsgEvent, "", protocol.EventBody{Kind: kind, Severity: severity, UserID: uid, Data: data})
	}
}

// ReportEvent lets enforcement modules (T-11/T-12) report app/proxy/security events.
func (s *Station) ReportEvent(kind, severity string, data map[string]any) {
	s.event(kind, severity, data)
}
