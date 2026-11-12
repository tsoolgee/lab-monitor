package protocol

import (
	"encoding/json"
	"errors"
	"sync"
	"time"
)

// Command types (spec FR-C4). There is deliberately no "run shell command" type (SEC-C5).
const (
	CmdLockStation       = "LockStation"
	CmdUnlockStation     = "UnlockStation"
	CmdForceLogoff       = "ForceLogoff"
	CmdRebootHost        = "RebootHost"
	CmdShutdownHost      = "ShutdownHost"
	CmdSyncPolicy        = "SyncPolicy"
	CmdUpdateAgent       = "UpdateAgent"
	CmdEnterMaintenance  = "EnterMaintenance"
	CmdExitMaintenance   = "ExitMaintenance"
	CmdStartRemote       = "StartRemoteSession"
	CmdStopRemote        = "StopRemoteSession"
	CmdScreenshot        = "Screenshot"
	CmdSendMessage       = "SendMessage"
	CmdCollectDiag       = "CollectDiagnostics"
	CmdRevokeCredentials = "RevokeCredentials"
	// CmdRunScript runs PowerShell as SYSTEM (SEC-C5: off by default, SuperAdmin
	// only, the whole script is signed and audited).
	CmdRunScript = "RunScript"
	// CmdListDir: names in one station folder (the panel's folder picker for the file browser settings).
	CmdListDir = "ListDir"
	// CmdLockInput locks the station's own mouse and keyboard for minutes (0 = unlock).
	CmdLockInput = "LockInput"
	// CmdGetLogs asks for the end of a station log (service | shell) for the panel.
	CmdGetLogs = "GetLogs"
)

var knownCommands = map[string]bool{
	CmdLockStation: true, CmdUnlockStation: true, CmdForceLogoff: true, CmdRebootHost: true,
	CmdShutdownHost: true, CmdSyncPolicy: true, CmdUpdateAgent: true, CmdEnterMaintenance: true,
	CmdExitMaintenance: true, CmdStartRemote: true, CmdStopRemote: true, CmdScreenshot: true,
	CmdSendMessage: true, CmdCollectDiag: true, CmdRevokeCredentials: true, CmdRunScript: true,
	CmdListDir: true, CmdLockInput: true, CmdGetLogs: true,
}

// Command is the signed payload of a server->station command (SEC-C3).
type Command struct {
	ID        string          `json:"command_id"`
	StationID string          `json:"station_id"`
	IssuedAt  int64           `json:"issued_at"`  // unix seconds
	ExpiresAt int64           `json:"expires_at"` // unix seconds
	Nonce     string          `json:"nonce"`
	Type      string          `json:"type"`
	Params    json.RawMessage `json:"params,omitempty"`
	IssuedBy  string          `json:"issued_by"`
}

var (
	ErrExpired        = errors.New("command expired")
	ErrNotYetValid    = errors.New("command issued in the future")
	ErrWrongStation   = errors.New("command addressed to another station")
	ErrReplay         = errors.New("command replayed")
	ErrUnknownCommand = errors.New("unknown command type")
)

// MaxClockSkew tolerated between server and station.
const MaxClockSkew = 2 * time.Minute

// ReplayGuard remembers command IDs and nonces until they expire.
type ReplayGuard struct {
	mu   sync.Mutex
	seen map[string]int64 // key -> expires_at
}

func NewReplayGuard() *ReplayGuard { return &ReplayGuard{seen: map[string]int64{}} }

// check records the keys; false if any was already seen and not yet expired.
func (g *ReplayGuard) check(now int64, exp int64, keys ...string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, e := range g.seen { // prune
		if e < now {
			delete(g.seen, k)
		}
	}
	for _, k := range keys {
		if _, dup := g.seen[k]; dup {
			return false
		}
	}
	for _, k := range keys {
		g.seen[k] = exp
	}
	return true
}

// VerifyCommand checks signature, tag, addressing, validity window and replay.
func VerifyCommand(k Keyring, s Signed, stationID string, g *ReplayGuard, now time.Time) (Command, error) {
	var c Command
	if err := k.Open(s, TagCommand, &c); err != nil {
		return Command{}, err
	}
	if !knownCommands[c.Type] {
		return Command{}, ErrUnknownCommand
	}
	if c.StationID != stationID {
		return Command{}, ErrWrongStation
	}
	n := now.Unix()
	if c.ExpiresAt < n {
		return Command{}, ErrExpired
	}
	if c.IssuedAt > n+int64(MaxClockSkew/time.Second) {
		return Command{}, ErrNotYetValid
	}
	if c.ID == "" || c.Nonce == "" || !g.check(n, c.ExpiresAt, "id:"+c.ID, "nonce:"+c.Nonce) {
		return Command{}, ErrReplay
	}
	return c, nil
}
