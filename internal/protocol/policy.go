package protocol

import (
	"errors"
	"time"

	"lab-monitor/internal/matcher"
)

// Policy is the signed effective policy for one station (FR-E1, FR-E2, FR-E3).
type Policy struct {
	StationID  string             `json:"station_id"`
	Version    int64              `json:"version"`     // strictly increasing per station (anti-rollback)
	IssuedAt   int64              `json:"issued_at"`
	ValidUntil int64              `json:"valid_until"` // offline cache lifetime
	FailMode   string             `json:"fail_mode"`   // FailLock | FailGrace
	Apps       matcher.AppProfile `json:"apps"`
	AllowURLs  []string           `json:"allow_urls"`
	BlockURLs  []string           `json:"block_urls"`
	Features   map[string]bool    `json:"features"` // on/off switch for every feature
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
