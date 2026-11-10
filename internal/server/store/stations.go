package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"regexp"
)

// Station statuses (FR-T3).
const (
	StationProvisioning = "Provisioning"
	StationOnline       = "Online"
	StationDegraded     = "Degraded"
	StationOffline      = "Offline"
	StationMaintenance  = "Maintenance"
	StationQuarantined  = "Quarantined"
	StationRevoked      = "Revoked"
)

// Station is one row of stations.
type Station struct {
	StationID        string
	DisplayName      string
	GroupName        string
	MAC              string
	LastIP           string
	ReservedIP       string
	CertSerial       string
	CertFingerprint  string
	CertExpiresAt    *int64
	Revoked          bool
	Status           string
	LastHeartbeat    *int64
	LastSeq          int64
	ServiceVersion   string
	PolicyVersion    int64
	CurrentSessionID string
	IntegrityJSON    string
	MetricsJSON      string
	MaintenanceUntil *int64
	EnrolledAt       *int64
	Notes            string
}

var stationIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)

var ErrBadStationID = errors.New("station id must be 1-32 chars: letters, digits, - and _")

// ValidStationID reports whether id is acceptable (it ends up in a certificate CN).
func ValidStationID(id string) bool { return stationIDRe.MatchString(id) }

const stationCols = `station_id, display_name, group_name, mac, last_ip, reserved_ip, cert_serial, cert_fingerprint,
 cert_expires_at, revoked, status, last_heartbeat, last_seq, service_version, policy_version,
 COALESCE(current_session_id,''), integrity_json, metrics_json, maintenance_until, enrolled_at, notes`

func scanStation(r interface{ Scan(...any) error }) (Station, error) {
	var s Station
	var exp, hb, mu, en sql.NullInt64
	var rev int64
	err := r.Scan(&s.StationID, &s.DisplayName, &s.GroupName, &s.MAC, &s.LastIP, &s.ReservedIP, &s.CertSerial,
		&s.CertFingerprint, &exp, &rev, &s.Status, &hb, &s.LastSeq, &s.ServiceVersion, &s.PolicyVersion,
		&s.CurrentSessionID, &s.IntegrityJSON, &s.MetricsJSON, &mu, &en, &s.Notes)
	if errors.Is(err, sql.ErrNoRows) {
		return Station{}, ErrNotFound
	}
	if err != nil {
		return Station{}, err
	}
	s.Revoked = rev != 0
	s.CertExpiresAt, s.LastHeartbeat, s.MaintenanceUntil, s.EnrolledAt = ptr(exp), ptr(hb), ptr(mu), ptr(en)
	return s, nil
}

// CreateStation registers a station before enrollment.
func (t *Tx) CreateStation(id, displayName, group string) error {
	if !ValidStationID(id) {
		return ErrBadStationID
	}
	_, err := t.exec(`INSERT INTO stations (station_id, display_name, group_name, status) VALUES (?,?,?,?)`,
		id, displayName, group, StationProvisioning)
	if isUnique(err) {
		return ErrConflict
	}
	return err
}

// StationByID loads one station.
func (t *Tx) StationByID(id string) (Station, error) {
	return scanStation(t.queryRow(`SELECT `+stationCols+` FROM stations WHERE station_id=?`, id))
}

// ListStations returns all stations ordered by group then id.
func (t *Tx) ListStations() ([]Station, error) {
	rows, err := t.query(`SELECT ` + stationCols + ` FROM stations ORDER BY group_name, station_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Station
	for rows.Next() {
		s, err := scanStation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// UpdateStationInfo edits admin fields.
func (t *Tx) UpdateStationInfo(id, displayName, group, reservedIP, notes string) error {
	res, err := t.exec(`UPDATE stations SET display_name=?, group_name=?, reserved_ip=?, notes=? WHERE station_id=?`,
		displayName, group, reservedIP, notes, id)
	return mustAffect(res, err)
}

// SetStationCert records a newly issued certificate (enrollment or renewal) and un-revokes.
func (t *Tx) SetStationCert(id, serial, fingerprint string, expiresAt int64) error {
	res, err := t.exec(`UPDATE stations SET cert_serial=?, cert_fingerprint=?, cert_expires_at=?, revoked=0,
		enrolled_at=COALESCE(enrolled_at, ?), status=CASE WHEN status IN (?,?) THEN ? ELSE status END WHERE station_id=?`,
		serial, fingerprint, expiresAt, t.now, StationProvisioning, StationRevoked, StationOffline, id)
	return mustAffect(res, err)
}

// RevokeStation invalidates the station's certificate immediately (SEC-I3).
func (t *Tx) RevokeStation(id string) error {
	res, err := t.exec(`UPDATE stations SET revoked=1, status=?, cert_fingerprint='' WHERE station_id=?`, StationRevoked, id)
	return mustAffect(res, err)
}

// SetStationStatus changes the status.
func (t *Tx) SetStationStatus(id, status string) error {
	res, err := t.exec(`UPDATE stations SET status=? WHERE station_id=?`, status, id)
	return mustAffect(res, err)
}

// SetStationMaintenance sets/clears maintenance mode (nil = clear).
func (t *Tx) SetStationMaintenance(id string, until *int64) error {
	res, err := t.exec(`UPDATE stations SET maintenance_until=? WHERE station_id=?`, nullInt(until), id)
	return mustAffect(res, err)
}

// Heartbeat is what a station reports every few seconds (FR-T1, FR-T2).
type Heartbeat struct {
	Seq            int64
	IP, MAC        string
	ServiceVersion string
	PolicyVersion  int64
	SessionID      string
	IntegrityJSON  string
	MetricsJSON    string
}

var ErrStaleSeq = errors.New("heartbeat sequence not newer than last")

// RecordHeartbeat stores a heartbeat. Seq must grow (a restarted service starts
// again from 1 — the caller resets with ResetHeartbeatSeq on a new connection).
func (t *Tx) RecordHeartbeat(id string, h Heartbeat) error {
	var last int64
	if err := t.queryRow(`SELECT last_seq FROM stations WHERE station_id=?`, id).Scan(&last); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if h.Seq <= last {
		return ErrStaleSeq
	}
	if h.IntegrityJSON == "" {
		h.IntegrityJSON = "{}"
	}
	if h.MetricsJSON == "" {
		h.MetricsJSON = "{}"
	}
	_, err := t.exec(`UPDATE stations SET last_seq=?, last_heartbeat=?, last_ip=?, mac=CASE WHEN ?<>'' THEN ? ELSE mac END,
		service_version=?, policy_version=?, current_session_id=?, integrity_json=?, metrics_json=? WHERE station_id=?`,
		h.Seq, t.now, h.IP, h.MAC, h.MAC, h.ServiceVersion, h.PolicyVersion, nullStr(h.SessionID), h.IntegrityJSON, h.MetricsJSON, id)
	return err
}

// ResetHeartbeatSeq is called when a station opens a new authenticated connection.
func (t *Tx) ResetHeartbeatSeq(id string) error {
	_, err := t.exec(`UPDATE stations SET last_seq=0 WHERE station_id=?`, id)
	return err
}

// --- enrollment tokens (FR-I2) ---

// HashToken is how one-time tokens are stored (never in clear).
func HashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// AddEnrollmentToken stores the hash of a one-time token for station id.
func (t *Tx) AddEnrollmentToken(stationID, token string, createdBy *int64, expiresAt int64) error {
	_, err := t.exec(`INSERT INTO enrollment_tokens (token_hash, station_id, created_by, expires_at) VALUES (?,?,?,?)`,
		HashToken(token), stationID, nullInt(createdBy), expiresAt)
	return err
}

var ErrBadToken = errors.New("enrollment token invalid, used or expired")

// ConsumeEnrollmentToken marks the token used and returns its station. One use only.
func (t *Tx) ConsumeEnrollmentToken(token string) (string, error) {
	var sid string
	err := t.queryRow(`UPDATE enrollment_tokens SET used_at=? WHERE token_hash=? AND used_at IS NULL AND expires_at>=?
		RETURNING station_id`, t.now, HashToken(token), t.now).Scan(&sid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrBadToken
	}
	return sid, err
}
