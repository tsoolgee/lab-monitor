package protocol

import "encoding/json"

// Msg is the envelope of every message on the station <-> server WebSocket (FR-C1).
// Requests from the station carry an ID; the server's reply echoes it.
type Msg struct {
	Type string          `json:"type"`
	ID   string          `json:"id,omitempty"`
	Body json.RawMessage `json:"body,omitempty"`
}

// Station -> server.
const (
	MsgHeartbeat    = "heartbeat"
	MsgLogin        = "login"
	MsgEnter        = "enter"
	MsgLogout       = "logout"
	MsgPersonal     = "personal"
	MsgAck          = "ack"
	MsgOfflineUsage = "offline_usage"
	MsgRenew        = "renew"
	MsgEvent        = "event"         // app/proxy/security events reported by the service
	MsgExitPassword = "exit_password" // exit password changed locally on the station
	MsgScreenshot   = "screenshot"    // a JPEG (on command or periodic)
	MsgRemoteFrame  = "remote_frame"  // one frame of a remote-control session
	MsgLogUpload    = "log_upload"    // the end of a station log (answer to GetLogs)
	MsgPrint        = "print"         // a held print job: charge it (reply) or the station deletes it
	MsgAutoUpdate   = "auto_update"   // a kiosk admin at the station set its automatic update (stored on the server)
)

// Server -> station.
const (
	MsgWelcome     = "welcome"
	MsgTick        = "tick"
	MsgCommand     = "command" // Body is a Signed command
	MsgPolicy      = "policy"  // Body is a Signed policy
	MsgReply       = "reply"
	MsgRemoteInput = "remote_input" // input event for an active remote-control session
	MsgError       = "error"
)

// NewMsg builds an envelope.
func NewMsg(typ, id string, body any) (Msg, error) {
	m := Msg{Type: typ, ID: id}
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return m, err
		}
		m.Body = b
	}
	return m, nil
}

// HeartbeatBody follows spec FR-T2.
type HeartbeatBody struct {
	Seq            int64          `json:"seq"`
	TS             int64          `json:"ts"`
	ServiceVersion string         `json:"service_version"`
	ShellStatus    string         `json:"shell_status"`
	Session        *SessionReport `json:"session,omitempty"`
	PolicyVersion  int64          `json:"policy_version"`
	Integrity      Integrity      `json:"integrity"`
	Network        Network        `json:"network"`
	Metrics        map[string]any `json:"metrics,omitempty"`
}

// SessionReport is the station's view of the current session.
type SessionReport struct {
	SessionID  string `json:"session_id"`
	ElapsedSec int64  `json:"elapsed_sec"`
}

// Integrity checks reported every heartbeat (FR-T4). A false value raises an alert.
type Integrity struct {
	ServiceHashOK bool  `json:"service_hash_ok"`
	ShellHashOK   bool  `json:"shell_hash_ok"`
	FirewallOK    bool  `json:"firewall_ok"`
	ProxyOK       bool  `json:"proxy_ok"`
	GPOOK         bool  `json:"gpo_ok"`
	ClockDriftMS  int64 `json:"clock_drift_ms"`
	// Unchecked lists checks this service version cannot perform yet; they are
	// reported honestly instead of as "ok" and are not counted as failures.
	Unchecked []string `json:"unchecked,omitempty"`
}

// Failed lists the checks that are not OK.
func (i Integrity) Failed() []string {
	skip := map[string]bool{}
	for _, u := range i.Unchecked {
		skip[u] = true
	}
	var f []string
	for _, c := range []struct {
		name string
		ok   bool
	}{{"service_hash", i.ServiceHashOK}, {"shell_hash", i.ShellHashOK}, {"firewall", i.FirewallOK}, {"proxy", i.ProxyOK}, {"gpo", i.GPOOK}} {
		if !c.ok && !skip[c.name] {
			f = append(f, c.name)
		}
	}
	return f
}

// Network identity of the station.
type Network struct {
	IP  string `json:"ip"`
	MAC string `json:"mac"`
}

// LoginBody: credentials typed on the lock screen, forwarded by the service.
type LoginBody struct {
	NationalID string `json:"national_id"`
	Password   string `json:"password"`
	// Force: the user confirmed disconnecting their session at another station
	Force bool `json:"force,omitempty"`
}

// SessionRef names a session.
type SessionRef struct {
	SessionID string `json:"session_id"`
}

// LogoutBody ends a session from the station.
type LogoutBody struct {
	SessionID string `json:"session_id"`
	Reason    string `json:"reason"` // logout | crash | policy_violation
}

// Ack statuses (FR-C6).
const (
	AckReceived  = "received"
	AckExecuting = "executing"
	AckSuccess   = "success"
	AckFailed    = "failed"
)

// AckBody reports progress of a command.
type AckBody struct {
	CommandID string `json:"command_id"`
	Status    string `json:"status"`
	Result    string `json:"result,omitempty"`
}

// OfflineUsageBody reports seconds used while disconnected (GRACE).
// PrintBody asks the server to charge a print job of the session's user.
type PrintBody struct {
	SessionID string `json:"session_id"`
	Sheets    int64  `json:"sheets"` // pages x copies
	Color     bool   `json:"color"`
	What      string `json:"what,omitempty"`    // printer · document, for the user's history
	Started   bool   `json:"started,omitempty"` // already printing: charge even beyond the debt limit
}

type OfflineUsageBody struct {
	SessionID string `json:"session_id"`
	Seconds   int64  `json:"seconds"`
}

// RenewBody asks for a new station certificate.
type RenewBody struct {
	CSRPEM string `json:"csr_pem"`
}

// EventBody is an app/proxy/security event from the service.
type EventBody struct {
	Kind     string         `json:"kind"`     // app | proxy | security
	Severity string         `json:"severity"` // info | warning | critical
	UserID   int64          `json:"user_id,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
}

// ScreenshotBody carries one JPEG (encoding/json base64-encodes []byte).
type ScreenshotBody struct {
	CommandID string `json:"command_id,omitempty"`
	JPEG      []byte `json:"jpeg"`
}

// LogUploadBody carries the end of a station log to the server.
type LogUploadBody struct {
	CommandID string `json:"command_id"`
	Name      string `json:"name"` // service | shell
	Text      string `json:"text"`
}

// RemoteFrameBody is one frame of a remote session.
type RemoteFrameBody struct {
	RemoteID string `json:"remote_id"`
	JPEG     []byte `json:"jpeg"`
	Error    string `json:"error,omitempty"` // the station could not capture (shown to the viewer)
}

// RemoteInputBody is forwarded from the admin's browser to the station.
type RemoteInputBody struct {
	RemoteID string          `json:"remote_id"`
	Input    json.RawMessage `json:"input"`
}

// UpdateParams are the params of UpdateAgent: the station downloads each file
// from the server and accepts it only if its SHA-256 matches (the command is signed).
type UpdateParams struct {
	Version string            `json:"version"`
	Files   map[string]string `json:"files"` // name -> sha256 hex
	// AtRestart: automatic update; the station applies it only right after it
	// started (and with nobody logged in), otherwise at its next restart.
	AtRestart bool `json:"at_restart,omitempty"`
}

// RemoteParams are the params of StartRemoteSession / StopRemoteSession.
type RemoteParams struct {
	RemoteID string `json:"remote_id"`
	Level    string `json:"level,omitempty"` // view | control
	FPS      int    `json:"fps,omitempty"`
	MaxW     int    `json:"max_w,omitempty"`
	Quality  int    `json:"quality,omitempty"` // JPEG quality (0 = the station's default)
	Silent   bool   `json:"silent,omitempty"`  // the user is not told that someone is watching (the audit log still records it)
	Label    string `json:"label,omitempty"`   // shown next to the station's mouse while controlling (the admin's display name)
}

// WelcomeBody is the first message after the station connects.
type WelcomeBody struct {
	StationID    string          `json:"station_id"`
	ServerTime   int64           `json:"server_time"`
	HeartbeatSec int64           `json:"heartbeat_sec"`
	SigningKeys  []string        `json:"signing_keys"`
	Features     map[string]bool `json:"features"`
	// ScreenshotEverySec: periodic screenshots during a session (0 = off)
	ScreenshotEverySec int64 `json:"screenshot_every_sec,omitempty"`
}

// TickBody is the server's answer to a heartbeat with a session.
type TickBody struct {
	SessionID  string `json:"session_id"`
	AllowedSec int64  `json:"allowed_sec"`
	Closing    bool   `json:"closing,omitempty"` // the limit is the closing time
	Ended      bool   `json:"ended"`
	EndReason  string `json:"end_reason,omitempty"`
}

// ErrorBody is a structured error (FR-A3): a code, never a stack trace.
type ErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
	// already_logged_in: where, and whether the user may disconnect it
	Station     string `json:"station,omitempty"`
	CanTakeover bool   `json:"can_takeover,omitempty"`
}

// AutoUpdateBody: the station's own automatic update switch, set at the
// station by the logged-in kiosk admin ("" = like all the stations | on | off).
type AutoUpdateBody struct {
	Mode string `json:"mode"`
}

// ExitPasswordBody reports a local change of the exit password. Only the hash
// travels; the local tool verified the old password before allowing the change.
type ExitPasswordBody struct {
	Hash  string `json:"hash"`
	SetAt int64  `json:"set_at"`
	SetBy string `json:"set_by"` // free text from the local tool (who changed it)
}
