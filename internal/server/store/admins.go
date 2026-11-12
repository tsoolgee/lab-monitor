package store

import (
	"fmt"
	"database/sql"
	"errors"
	"strings"
)

// Admin roles (spec 4.5). Permissions per role live in httpapi.
const (
	RoleSuperAdmin = "SuperAdmin"
	RoleOperator   = "Operator"
	RoleSupport    = "Support"
	RoleReadOnly   = "ReadOnly"
)

var ValidRoles = map[string]bool{RoleSuperAdmin: true, RoleOperator: true, RoleSupport: true, RoleReadOnly: true}

// Admin is one row of admins.
type Admin struct {
	ID            int64
	Username      string
	PasswordHash  string
	TOTPSecret    string
	TOTPConfirmed bool
	TOTPLastStep  int64
	Role          string
	AllowedIPs    string
	FailedLogins  int64
	LockedUntil   *int64
	LastLogin     *int64
	Disabled      bool
	TOTPOff       bool // two-step login turned off by the admin for their own account
	CreatedAt     int64
	DisplayName   string // what station users see ("" = "מנהל <id>")
	ProfileJSON   string // details + visibility (see httpapi/profile.go)
}

// ShownName is the admin's name for station users (never the username).
func (a Admin) ShownName() string {
	if strings.TrimSpace(a.DisplayName) != "" {
		return a.DisplayName
	}
	return fmt.Sprintf("מנהל %d", a.ID)
}

const adminCols = `id, username, password_hash, totp_secret, totp_confirmed, totp_last_step, role, allowed_ips,
 failed_logins, locked_until, last_login, disabled, totp_off, created_at, display_name, profile_json`

func scanAdmin(r interface{ Scan(...any) error }) (Admin, error) {
	var a Admin
	var conf, dis, off int64
	var lu, ll sql.NullInt64
	err := r.Scan(&a.ID, &a.Username, &a.PasswordHash, &a.TOTPSecret, &conf, &a.TOTPLastStep, &a.Role, &a.AllowedIPs,
		&a.FailedLogins, &lu, &ll, &dis, &off, &a.CreatedAt, &a.DisplayName, &a.ProfileJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	a.TOTPConfirmed, a.Disabled, a.TOTPOff = conf != 0, dis != 0, off != 0
	a.LockedUntil, a.LastLogin = ptr(lu), ptr(ll)
	return a, err
}

var ErrBadRole = errors.New("bad role")

// SetAdminTOTPOff turns two-step login off (the secret is forgotten) or back on
// (the admin sets up the authenticator app again at the next login).
func (t *Tx) SetAdminTOTPOff(id int64, off bool) error {
	res, err := t.exec(`UPDATE admins SET totp_off=?, totp_secret='', totp_confirmed=0, totp_last_step=0 WHERE id=?`, boolInt(off), id)
	return mustAffect(res, err)
}

// CreateAdmin adds an admin.
func (t *Tx) CreateAdmin(username, passwordHash, role, allowedIPs string) (int64, error) {
	if !ValidRoles[role] {
		return 0, ErrBadRole
	}
	username = strings.ToLower(strings.TrimSpace(username))
	if username == "" {
		return 0, errors.New("empty username")
	}
	res, err := t.exec(`INSERT INTO admins (username, password_hash, role, allowed_ips, created_at) VALUES (?,?,?,?,?)`,
		username, passwordHash, role, allowedIPs, t.now)
	if isUnique(err) {
		return 0, ErrConflict
	}
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// CountAdmins returns how many admins exist (0 = first-run bootstrap needed).
func (t *Tx) CountAdmins() (int64, error) {
	var n int64
	err := t.queryRow(`SELECT COUNT(*) FROM admins`).Scan(&n)
	return n, err
}

// AdminByUsername loads an admin.
func (t *Tx) AdminByUsername(u string) (Admin, error) {
	return scanAdmin(t.queryRow(`SELECT `+adminCols+` FROM admins WHERE username=?`, strings.ToLower(strings.TrimSpace(u))))
}

// AdminByID loads an admin.
func (t *Tx) AdminByID(id int64) (Admin, error) {
	return scanAdmin(t.queryRow(`SELECT `+adminCols+` FROM admins WHERE id=?`, id))
}

// ListAdmins returns all admins.
func (t *Tx) ListAdmins() ([]Admin, error) {
	rows, err := t.query(`SELECT ` + adminCols + ` FROM admins ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Admin
	for rows.Next() {
		a, err := scanAdmin(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpdateAdmin changes role, allowed IPs and disabled flag.
func (t *Tx) UpdateAdmin(id int64, role, allowedIPs string, disabled bool) error {
	if !ValidRoles[role] {
		return ErrBadRole
	}
	res, err := t.exec(`UPDATE admins SET role=?, allowed_ips=?, disabled=? WHERE id=?`, role, allowedIPs, boolInt(disabled), id)
	return mustAffect(res, err)
}

// CountActiveSuperAdmins counts enabled SuperAdmins (never let it drop to 0).
func (t *Tx) CountActiveSuperAdmins() (int64, error) {
	var n int64
	err := t.queryRow(`SELECT COUNT(*) FROM admins WHERE role=? AND disabled=0`, RoleSuperAdmin).Scan(&n)
	return n, err
}

// SetAdminPassword replaces an admin's password hash.
func (t *Tx) SetAdminPassword(id int64, hash string) error {
	res, err := t.exec(`UPDATE admins SET password_hash=? WHERE id=?`, hash, id)
	return mustAffect(res, err)
}

// SetAdminTOTP stores a new (unconfirmed) secret; "" resets 2FA.
func (t *Tx) SetAdminTOTP(id int64, secret string) error {
	res, err := t.exec(`UPDATE admins SET totp_secret=?, totp_confirmed=0, totp_last_step=0 WHERE id=?`, secret, id)
	return mustAffect(res, err)
}

// UseAdminTOTPStep confirms the secret and records the step; false if the step
// was already used (a code can't be used twice).
func (t *Tx) UseAdminTOTPStep(id, step int64) (bool, error) {
	res, err := t.exec(`UPDATE admins SET totp_last_step=?, totp_confirmed=1 WHERE id=? AND totp_last_step < ?`, step, id, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecordAdminFailure counts a failed login and locks after maxFails.
func (t *Tx) RecordAdminFailure(id, maxFails, lockSec int64) error {
	var n int64
	if err := t.queryRow(`UPDATE admins SET failed_logins=failed_logins+1 WHERE id=? RETURNING failed_logins`, id).Scan(&n); err != nil {
		return err
	}
	if n >= maxFails {
		_, err := t.exec(`UPDATE admins SET locked_until=?, failed_logins=0 WHERE id=?`, t.now+lockSec, id)
		return err
	}
	return nil
}

// AdminLoggedIn resets failures and records the login time.
func (t *Tx) AdminLoggedIn(id int64) error {
	_, err := t.exec(`UPDATE admins SET failed_logins=0, locked_until=NULL, last_login=? WHERE id=?`, t.now, id)
	return err
}

// AdminSession is a logged-in browser session.
type AdminSession struct {
	TokenHash string
	AdminID   int64
	CSRF      string
	CreatedAt int64
	ExpiresAt int64
	LastUsed  int64
	SourceIP  string
}

// CreateAdminSession stores a session by token hash.
func (t *Tx) CreateAdminSession(s AdminSession) error {
	_, err := t.exec(`INSERT INTO admin_sessions (token_hash, admin_id, csrf, created_at, expires_at, last_used, source_ip) VALUES (?,?,?,?,?,?,?)`,
		s.TokenHash, s.AdminID, s.CSRF, t.now, s.ExpiresAt, t.now, s.SourceIP)
	return err
}

// AdminSessionByHash loads a session.
func (t *Tx) AdminSessionByHash(h string) (AdminSession, error) {
	var s AdminSession
	err := t.queryRow(`SELECT token_hash, admin_id, csrf, created_at, expires_at, last_used, source_ip FROM admin_sessions WHERE token_hash=?`, h).
		Scan(&s.TokenHash, &s.AdminID, &s.CSRF, &s.CreatedAt, &s.ExpiresAt, &s.LastUsed, &s.SourceIP)
	if errors.Is(err, sql.ErrNoRows) {
		return s, ErrNotFound
	}
	return s, err
}

// TouchAdminSession records activity.
func (t *Tx) TouchAdminSession(h string) error {
	_, err := t.exec(`UPDATE admin_sessions SET last_used=? WHERE token_hash=?`, t.now, h)
	return err
}

// DeleteAdminSession logs out one session.
func (t *Tx) DeleteAdminSession(h string) error {
	_, err := t.exec(`DELETE FROM admin_sessions WHERE token_hash=?`, h)
	return err
}

// DeleteAdminSessions logs an admin out everywhere (password change, disable).
func (t *Tx) DeleteAdminSessions(adminID int64) error {
	_, err := t.exec(`DELETE FROM admin_sessions WHERE admin_id=?`, adminID)
	return err
}

// PruneAdminSessions removes expired sessions.
func (t *Tx) PruneAdminSessions() error {
	_, err := t.exec(`DELETE FROM admin_sessions WHERE expires_at < ?`, t.now)
	return err
}

// SetAdminDisplayName sets the name station users see.
func (t *Tx) SetAdminDisplayName(id int64, name string) error {
	name = strings.TrimSpace(name)
	if len([]rune(name)) > 40 {
		name = string([]rune(name)[:40])
	}
	res, err := t.exec(`UPDATE admins SET display_name=? WHERE id=?`, name, id)
	return mustAffect(res, err)
}

// SetAdminProfile stores an admin's own profile (JSON, validated by the caller).
func (t *Tx) SetAdminProfile(id int64, profileJSON string) error {
	res, err := t.exec(`UPDATE admins SET profile_json=? WHERE id=?`, profileJSON, id)
	return mustAffect(res, err)
}
