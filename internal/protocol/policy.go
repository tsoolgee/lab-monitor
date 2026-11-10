package protocol

import (
	"errors"
	"fmt"
	"time"

	"lab-monitor/internal/matcher"
)

// Policy is the signed effective policy for one station (FR-E1, FR-E2, FR-E3).
type Policy struct {
	StationID  string             `json:"station_id"`
	Version    int64              `json:"version"` // strictly increasing per station (anti-rollback)
	IssuedAt   int64              `json:"issued_at"`
	ValidUntil int64              `json:"valid_until"` // offline cache lifetime
	FailMode   string             `json:"fail_mode"`   // FailLock | FailGrace
	Apps       matcher.AppProfile `json:"apps"`
	AllowURLs  []string           `json:"allow_urls"`
	BlockURLs  []string           `json:"block_urls"`
	Features   map[string]bool    `json:"features"`           // on/off switch for every feature
	UserID     int64              `json:"user_id,omitempty"`  // 0 = lock screen / no user
	Schedule   []Window           `json:"schedule,omitempty"` // empty = any time
	Timezone   string             `json:"timezone,omitempty"`
	// ExitPassword unlocks the kiosk to the Windows desktop (break-glass). nil = exit disabled.
	ExitPassword *ExitPassword `json:"exit_password,omitempty"`
	// LocalExitPassword is the station's own exit password (set at install, by the
	// local admin tool, or for this station from the panel). Both passwords work.
	LocalExitPassword *ExitPassword `json:"local_exit_password,omitempty"`
	// NetLossRebootSec: reboot after this long without the server (0 = never; nil-safe default 180)
	NetLossRebootSec *int64 `json:"net_loss_reboot_sec,omitempty"`
}

// ExitPassword is the argon2id hash of the kiosk exit password and when it was set.
// The station keeps whichever is newer: this one or a local change not yet synced.
type ExitPassword struct {
	Hash  string `json:"hash"`
	SetAt int64  `json:"set_at"`
}

// Window is a weekly time range when using the station is allowed.
type Window struct {
	Days []int  `json:"days"` // 0 = Sunday
	From string `json:"from"` // "HH:MM"
	To   string `json:"to"`   // "HH:MM", exclusive; "24:00" allowed
}

// NewerExit returns whichever exit password was set later (either may be nil).
// The station uses it to choose between the policy's password and a local
// change it has not been able to sync yet.
func NewerExit(a, b *ExitPassword) *ExitPassword {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	case b.SetAt > a.SetAt:
		return b
	}
	return a
}

// Allowed reports whether t falls inside any window (no windows = always).
func Allowed(ws []Window, t time.Time) bool {
	if len(ws) == 0 {
		return true
	}
	m := t.Hour()*60 + t.Minute()
	for _, w := range ws {
		from, ok1 := hhmm(w.From)
		to, ok2 := hhmm(w.To)
		if !ok1 || !ok2 {
			continue
		}
		for _, d := range w.Days {
			if d == int(t.Weekday()) && m >= from && m < to {
				return true
			}
		}
	}
	return false
}

func hhmm(s string) (int, bool) {
	var h, m int
	if _, err := fmt.Sscanf(s, "%d:%d", &h, &m); err != nil || h < 0 || h > 24 || m < 0 || m > 59 || (h == 24 && m != 0) {
		return 0, false
	}
	return h*60 + m, true
}

const (
	FailLock  = "LOCK"
	FailGrace = "GRACE"
)

var (
	ErrRollback = errors.New("policy version is not newer than the cached one")
	ErrStale    = errors.New("policy no longer valid")
)

// VerifyPolicy checks signature, addressing and anti-rollback against lastVersion.
func VerifyPolicy(k Keyring, s Signed, stationID string, lastVersion int64) (Policy, error) {
	var p Policy
	if err := k.Open(s, TagPolicy, &p); err != nil {
		return Policy{}, err
	}
	if p.StationID != stationID {
		return Policy{}, ErrWrongStation
	}
	if p.Version <= lastVersion {
		return Policy{}, ErrRollback
	}
	if p.FailMode != FailLock && p.FailMode != FailGrace {
		p.FailMode = FailLock // never open up
	}
	return p, nil
}

// Valid reports whether a cached policy may still be used at now.
func (p Policy) Valid(now time.Time) bool { return now.Unix() <= p.ValidUntil }
