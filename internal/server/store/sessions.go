package store

import (
	"database/sql"
	"errors"
)

// Session states.
const (
	SessLobby  = "lobby"  // credentials accepted, user is in the personal area
	SessActive = "active" // user entered the computer
	SessClosed = "closed"
)

// End reasons.
const (
	EndLogout          = "logout"
	EndTimeExpired     = "time_expired"
	EndAdminForced     = "admin_forced"
	EndStationOffline  = "station_offline"
	EndCrash           = "crash"
	EndPolicyViolation = "policy_violation"
	EndLobbyTimeout    = "lobby_timeout" // sat too long in the personal area
	EndReplaced        = "replaced"      // user logged in elsewhere with concurrent_policy=takeover
	EndClosingHours    = "closing_hours" // the opening hours ended (balance was left)
)

// Session is one row of sessions.
type Session struct {
	SessionID       string
	UserID          int64
	StationID       string
	State           string
	StartedAt       int64
	EnteredAt       *int64
	LastChargeAt    *int64
	LastSeenAt      int64
	EndedAt         *int64
	EndReason       string
	SecondsUsed     int64
	LobbySeconds    int64
	CostAgorot      int64
	OfflineReported bool
}

const sessCols = `session_id, user_id, station_id, state, started_at, entered_at, last_charge_at, last_seen_at,
 ended_at, COALESCE(end_reason,''), seconds_used, lobby_seconds, cost_agorot, offline_reported`

func scanSession(r interface{ Scan(...any) error }) (Session, error) {
	var s Session
	var en, lc, ed sql.NullInt64
	var off int64
	err := r.Scan(&s.SessionID, &s.UserID, &s.StationID, &s.State, &s.StartedAt, &en, &lc, &s.LastSeenAt, &ed,
		&s.EndReason, &s.SecondsUsed, &s.LobbySeconds, &s.CostAgorot, &off)
	s.OfflineReported = off != 0
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, err
	}
	s.EnteredAt, s.LastChargeAt, s.EndedAt = ptr(en), ptr(lc), ptr(ed)
	return s, nil
}

// InsertSession creates a session row.
func (t *Tx) InsertSession(s Session) error {
	_, err := t.exec(`INSERT INTO sessions (session_id, user_id, station_id, state, started_at, entered_at, last_charge_at,
		last_seen_at) VALUES (?,?,?,?,?,?,?,?)`, s.SessionID, s.UserID, s.StationID, s.State, s.StartedAt,
		nullInt(s.EnteredAt), nullInt(s.LastChargeAt), s.LastSeenAt)
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

// SaveSession writes back the mutable fields.
func (t *Tx) SaveSession(s Session) error {
	res, err := t.exec(`UPDATE sessions SET state=?, entered_at=?, last_charge_at=?, last_seen_at=?, ended_at=?,
		end_reason=?, seconds_used=?, lobby_seconds=?, cost_agorot=?, offline_reported=? WHERE session_id=?`,
		s.State, nullInt(s.EnteredAt), nullInt(s.LastChargeAt), s.LastSeenAt, nullInt(s.EndedAt), nullStr(s.EndReason),
		s.SecondsUsed, s.LobbySeconds, s.CostAgorot, boolInt(s.OfflineReported), s.SessionID)
	return mustAffect(res, err)
}

// SessionByID loads a session.
func (t *Tx) SessionByID(id string) (Session, error) {
	return scanSession(t.queryRow(`SELECT `+sessCols+` FROM sessions WHERE session_id=?`, id))
}

func (t *Tx) sessions(q string, args ...any) ([]Session, error) {
	rows, err := t.query(`SELECT `+sessCols+` FROM sessions `+q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		s, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// OpenSessionsForUser returns the user's non-closed sessions, oldest first.
func (t *Tx) OpenSessionsForUser(userID int64) ([]Session, error) {
	return t.sessions(`WHERE user_id=? AND state<>'closed' ORDER BY started_at`, userID)
}

// OpenSessionsForStation returns the station's non-closed sessions.
func (t *Tx) OpenSessionsForStation(stationID string) ([]Session, error) {
	return t.sessions(`WHERE station_id=? AND state<>'closed' ORDER BY started_at`, stationID)
}

// OpenSessions returns every non-closed session.
func (t *Tx) OpenSessions() ([]Session, error) {
	return t.sessions(`WHERE state<>'closed' ORDER BY started_at`)
}

// RecentSessions returns the user's newest sessions.
func (t *Tx) RecentSessions(userID int64, limit int) ([]Session, error) {
	return t.sessions(`WHERE user_id=? ORDER BY started_at DESC LIMIT ?`, userID, limit)
}

// AddUsage records billable seconds ending at ts.
func (t *Tx) AddUsage(userID int64, sessionID string, ts, seconds int64) error {
	if seconds <= 0 {
		return nil
	}
	_, err := t.exec(`INSERT INTO usage_log (user_id, session_id, ts, seconds) VALUES (?,?,?,?)`, userID, sessionID, ts, seconds)
	return err
}

// UsageBetween sums billable seconds with from <= ts < to (to<=0 = no upper bound).
func (t *Tx) UsageBetween(userID, from, to int64) (int64, error) {
	if to <= 0 {
		to = 1 << 62
	}
	var n int64
	err := t.queryRow(`SELECT COALESCE(SUM(seconds),0) FROM usage_log WHERE user_id=? AND ts>=? AND ts<?`, userID, from, to).Scan(&n)
	return n, err
}
