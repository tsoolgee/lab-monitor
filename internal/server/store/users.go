package store

import (
	"fmt"
	"database/sql"
	"errors"
	"strings"
)

// NormalizeNationalID keeps digits only and left-pads to 9 (same rule as the old agent).
// Returns "" when the input can't be a ת.ז.
func NormalizeNationalID(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	d := b.String()
	if len(d) == 0 || len(d) > 9 {
		return ""
	}
	return strings.Repeat("0", 9-len(d)) + d
}

// User is one row of users. Balances are read-only here: change them via Tx.ApplyLedger.
type User struct {
	ID                    int64
	NationalID            string
	DisplayName           string
	PasswordHash          string
	RoleGroupID           *int64
	RemainingTimeSec      int64
	CreditAgorot          int64
	Active                bool
	ValidFrom, ValidUntil *int64
	MaxConcurrent         int64
	QuotaDaily            *int64 // seconds; nil = no quota
	QuotaWeekly           *int64
	QuotaMonthly          *int64
	QuotaTotal            *int64
	LobbyMaxSec           *int64 // personal-area limit; nil = global setting
	MaxDebtAgorot         *int64 // credit may go this far below 0; nil = group/general
	HoursJSON             *string
	FailedLogins          int64
	LockedUntil           *int64
	CreatedAt, UpdatedAt  int64
	KioskAdmin            bool // may leave the kiosk at a station (offered at login)
}

// UserFields are the admin-editable fields.
type UserFields struct {
	DisplayName           string
	RoleGroupID           *int64
	Active                bool
	ValidFrom, ValidUntil *int64
	MaxConcurrent         int64
	QuotaDaily            *int64
	QuotaWeekly           *int64
	QuotaMonthly          *int64
	QuotaTotal            *int64
	LobbyMaxSec           *int64
	MaxDebtAgorot         *int64
	HoursJSON             *string // nil = group/general, "always" = any time, else JSON windows
}

var ErrBadNationalID = errors.New("invalid national id")

const userCols = `id, national_id, display_name, password_hash, role_group_id, remaining_time_sec,
 credit_agorot, is_active, valid_from, valid_until, max_concurrent_sessions, quota_daily_sec,
 quota_weekly_sec, quota_monthly_sec, quota_total_sec, lobby_max_sec, max_debt_agorot, hours_json, failed_logins, locked_until, created_at, updated_at, kiosk_admin`

func scanUser(r interface{ Scan(...any) error }) (User, error) {
	var u User
	var rg, vf, vu, qd, qw, qm, qt, lm, md, lu sql.NullInt64
	var hj sql.NullString
	var active, kadmin int64
	err := r.Scan(&u.ID, &u.NationalID, &u.DisplayName, &u.PasswordHash, &rg, &u.RemainingTimeSec,
		&u.CreditAgorot, &active, &vf, &vu, &u.MaxConcurrent, &qd, &qw, &qm, &qt, &lm, &md, &hj, &u.FailedLogins, &lu,
		&u.CreatedAt, &u.UpdatedAt, &kadmin)
	u.KioskAdmin = kadmin != 0
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	u.Active = active != 0
	u.RoleGroupID, u.ValidFrom, u.ValidUntil = ptr(rg), ptr(vf), ptr(vu)
	u.QuotaDaily, u.QuotaWeekly, u.QuotaMonthly, u.QuotaTotal = ptr(qd), ptr(qw), ptr(qm), ptr(qt)
	u.LockedUntil, u.LobbyMaxSec, u.MaxDebtAgorot = ptr(lu), ptr(lm), ptr(md)
	if hj.Valid {
		u.HoursJSON = &hj.String
	}
	return u, nil
}

// CreateUser inserts a user with zero balance (initial balance must be a ledger top-up).
func (t *Tx) CreateUser(nationalID, passwordHash string, f UserFields) (int64, error) {
	nid := NormalizeNationalID(nationalID)
	if nid == "" {
		return 0, ErrBadNationalID
	}
	if f.MaxConcurrent <= 0 {
		f.MaxConcurrent = 1
	}
	res, err := t.exec(`INSERT INTO users (national_id, display_name, password_hash, role_group_id, is_active,
		valid_from, valid_until, max_concurrent_sessions, quota_daily_sec, quota_weekly_sec, quota_monthly_sec,
		quota_total_sec, lobby_max_sec, max_debt_agorot, hours_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		nid, f.DisplayName, passwordHash, nullInt(f.RoleGroupID), boolInt(f.Active), nullInt(f.ValidFrom),
		nullInt(f.ValidUntil), f.MaxConcurrent, nullInt(f.QuotaDaily), nullInt(f.QuotaWeekly),
		nullInt(f.QuotaMonthly), nullInt(f.QuotaTotal), nullInt(f.LobbyMaxSec), nullInt(f.MaxDebtAgorot), nullStrP(f.HoursJSON), t.now, t.now)
	if err != nil {
		if isUnique(err) {
			return 0, ErrConflict
		}
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateUser replaces the admin-editable fields.
func (t *Tx) UpdateUser(id int64, f UserFields) error {
	if f.MaxConcurrent <= 0 {
		f.MaxConcurrent = 1
	}
	res, err := t.exec(`UPDATE users SET display_name=?, role_group_id=?, is_active=?, valid_from=?, valid_until=?,
		max_concurrent_sessions=?, quota_daily_sec=?, quota_weekly_sec=?, quota_monthly_sec=?, quota_total_sec=?, lobby_max_sec=?,
		max_debt_agorot=?, hours_json=?, updated_at=? WHERE id=?`,
		f.DisplayName, nullInt(f.RoleGroupID), boolInt(f.Active), nullInt(f.ValidFrom), nullInt(f.ValidUntil),
		f.MaxConcurrent, nullInt(f.QuotaDaily), nullInt(f.QuotaWeekly), nullInt(f.QuotaMonthly),
		nullInt(f.QuotaTotal), nullInt(f.LobbyMaxSec), nullInt(f.MaxDebtAgorot), nullStrP(f.HoursJSON), t.now, id)
	return mustAffect(res, err)
}

// SetPasswordHash replaces the password hash.
func (t *Tx) SetPasswordHash(id int64, hash string) error {
	res, err := t.exec(`UPDATE users SET password_hash=?, updated_at=? WHERE id=?`, hash, t.now, id)
	return mustAffect(res, err)
}

// UserByID loads a user.
func (t *Tx) UserByID(id int64) (User, error) {
	return scanUser(t.queryRow(`SELECT `+userCols+` FROM users WHERE id=?`, id))
}

// UserByNationalID loads a user by (normalized) ת.ז.
func (t *Tx) UserByNationalID(nid string) (User, error) {
	n := NormalizeNationalID(nid)
	if n == "" {
		return User{}, ErrNotFound
	}
	return scanUser(t.queryRow(`SELECT `+userCols+` FROM users WHERE national_id=?`, n))
}

// ListUsers returns all users ordered by display name.
func (t *Tx) ListUsers() ([]User, error) {
	rows, err := t.query(`SELECT ` + userCols + ` FROM users WHERE deleted_at IS NULL ORDER BY display_name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// RecordLoginFailure increments the failure counter and locks the account for
// lockSec once maxFails is reached. Returns the new counter.
func (t *Tx) RecordLoginFailure(id int64, maxFails, lockSec int64) (int64, error) {
	var n int64
	if err := t.queryRow(`UPDATE users SET failed_logins = failed_logins + 1 WHERE id=? RETURNING failed_logins`, id).Scan(&n); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	if maxFails > 0 && n >= maxFails {
		if _, err := t.exec(`UPDATE users SET locked_until=?, failed_logins=0 WHERE id=?`, t.now+lockSec, id); err != nil {
			return n, err
		}
	}
	return n, nil
}

// ResetLoginFailures clears the counter and any lock after a good login.
func (t *Tx) ResetLoginFailures(id int64) error {
	_, err := t.exec(`UPDATE users SET failed_logins=0, locked_until=NULL WHERE id=?`, id)
	return err
}

// CanLogIn reports whether the account state allows a login at now (credentials checked elsewhere).
func (u User) CanLogIn(now int64) (bool, string) {
	switch {
	case !u.Active:
		return false, "inactive"
	case u.LockedUntil != nil && *u.LockedUntil > now:
		return false, "locked"
	case u.ValidFrom != nil && now < *u.ValidFrom:
		return false, "not_yet_valid"
	case u.ValidUntil != nil && now > *u.ValidUntil:
		return false, "expired"
	}
	return true, ""
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func mustAffect(res sql.Result, err error) error {
	if err != nil {
		if isUnique(err) {
			return ErrConflict
		}
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

func isCheck(err error) bool {
	return err != nil && strings.Contains(err.Error(), "CHECK constraint failed")
}

// SetUserKioskAdmin marks a user who may leave the kiosk at a station.
func (t *Tx) SetUserKioskAdmin(id int64, on bool) error {
	v := 0
	if on {
		v = 1
	}
	res, err := t.exec(`UPDATE users SET kiosk_admin=?, updated_at=? WHERE id=?`, v, t.now, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteUser removes a user from the panel and from login. The row stays, so
// the ledger (and its integrity check), usage history, reports and chat keep
// working and keep the name; the ID number is freed for a new user.
func (t *Tx) DeleteUser(id int64) error {
	u, err := t.UserByID(id)
	if err != nil {
		return err
	}
	res, err := t.exec(`UPDATE users SET deleted_at=?, is_active=0, kiosk_admin=0, national_id=?, updated_at=? WHERE id=? AND deleted_at IS NULL`,
		t.now, fmt.Sprintf("deleted-%d-%s", id, u.NationalID), t.now, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	_, err = t.exec(`DELETE FROM user_apps WHERE user_id=?`, id)
	return err
}
