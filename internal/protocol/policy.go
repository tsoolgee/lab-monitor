package protocol

import (
	"encoding/json"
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
	// PanelURL: the admin panel's address from outside (e.g. a Cloudflare tunnel), for the station's tray menu
	PanelURL string `json:"panel_url,omitempty"`
	// BarMode: how the session bar may be moved (top | free | fixed; "" = free)
	BarMode string `json:"bar_mode,omitempty"`
	// LoginTitle: the title of the login screen ("" = the built-in one)
	LoginTitle string `json:"login_title,omitempty"`
	// Explorer: settings of the kiosk file browser (its config.json), from the panel
	Explorer json.RawMessage `json:"explorer,omitempty"`
	// AutoUpdate: this station updates by itself; AutoUpdateMode: its own
	// switch ("" = like all the stations | on | off), kept on the server
	AutoUpdate     bool   `json:"auto_update,omitempty"`
	AutoUpdateMode string `json:"auto_update_mode,omitempty"`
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

// OpenFor returns how many seconds from t the windows stay open without a
// break (windows that touch, e.g. a day ending 24:00 and the next one starting
// 00:00, count as one). 0 = closed now. No windows = always open (max).
//
// nil windows = always open; an empty, non-nil list = closed all week (the
// panel's hours table with no day ticked).
func OpenFor(ws []Window, t time.Time, max int64) int64 {
	if ws == nil {
		return max
	}
	if len(ws) == 0 {
		return 0
	}
	var total int64
	cur := t
	for i := 0; i < 15 && total < max; i++ {
		m := cur.Hour()*60 + cur.Minute()
		best := -1
		for _, w := range ws {
			from, ok1 := hhmm(w.From)
			to, ok2 := hhmm(w.To)
			if !ok1 || !ok2 {
				continue
			}
			for _, d := range w.Days {
				if d == int(cur.Weekday()) && m >= from && m < to && to > best {
					best = to
				}
			}
		}
		if best < 0 {
			break
		}
		// the closing time on the wall clock (correct on DST change days)
		end := time.Date(cur.Year(), cur.Month(), cur.Day(), best/60, best%60, 0, 0, cur.Location())
		if best == 24*60 {
			end = time.Date(cur.Year(), cur.Month(), cur.Day()+1, 0, 0, 0, 0, cur.Location())
		}
		if !end.After(cur) {
			break
		}
		total += int64(end.Sub(cur) / time.Second)
		cur = end
	}
	if total > max {
		total = max
	}
	return total
}

// ParseHours reads opening hours as stored for a user/group/the whole system:
// "" = not set, "always" = any time (no windows), else a JSON list of windows.
func ParseHours(s string) (ws []Window, set bool, err error) {
	switch s {
	case "":
		return nil, false, nil
	case "always":
		return nil, true, nil
	}
	if err := json.Unmarshal([]byte(s), &ws); err != nil {
		return nil, false, err
	}
	for _, w := range ws {
		if _, ok := hhmm(w.From); !ok {
			return nil, false, fmt.Errorf("bad time %q", w.From)
		}
		if _, ok := hhmm(w.To); !ok {
			return nil, false, fmt.Errorf("bad time %q", w.To)
		}
		for _, d := range w.Days {
			if d < 0 || d > 6 {
				return nil, false, fmt.Errorf("bad day %d", d)
			}
		}
	}
	if len(ws) == 0 {
		return []Window{}, true, nil // every day unticked: closed all week
	}
	return ws, true, nil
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
