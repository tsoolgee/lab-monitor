package store

import (
	"database/sql"
	"errors"
)

// Install keys: one key for many stations, so the station installer only asks
// for the station number. Each key expires, has a use limit and can be revoked;
// every use is audited. (One-time per-station tokens still work as before.)

// InstallKey is one row of install_keys (the key itself is never stored).
type InstallKey struct {
	ID        int64  `json:"id"`
	Label     string `json:"label"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	MaxUses   int64  `json:"max_uses"`
	Uses      int64  `json:"uses"`
	Revoked   bool   `json:"revoked"`
}

// AddInstallKey stores the hash of a new install key.
func (t *Tx) AddInstallKey(key, label string, expiresAt, maxUses int64, by *int64) (int64, error) {
	res, err := t.exec(`INSERT INTO install_keys (key_hash, label, created_by, created_at, expires_at, max_uses) VALUES (?,?,?,?,?,?)`,
		HashToken(key), label, nullInt(by), t.now, expiresAt, maxUses)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UseInstallKey counts one use; ErrBadToken if unknown, expired, revoked or used up.
func (t *Tx) UseInstallKey(key string) (int64, error) {
	var id int64
	err := t.queryRow(`UPDATE install_keys SET uses = uses + 1 WHERE key_hash=? AND revoked=0 AND expires_at>=? AND uses < max_uses
		RETURNING id`, HashToken(key), t.now).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrBadToken
	}
	return id, err
}

// ListInstallKeys returns all keys, newest first.
func (t *Tx) ListInstallKeys() ([]InstallKey, error) {
	rows, err := t.query(`SELECT id, label, created_at, expires_at, max_uses, uses, revoked FROM install_keys ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []InstallKey{}
	for rows.Next() {
		var k InstallKey
		var rev int64
		if err := rows.Scan(&k.ID, &k.Label, &k.CreatedAt, &k.ExpiresAt, &k.MaxUses, &k.Uses, &rev); err != nil {
			return nil, err
		}
		k.Revoked = rev != 0
		out = append(out, k)
	}
	return out, rows.Err()
}

// RevokeInstallKey stops a key immediately.
func (t *Tx) RevokeInstallKey(id int64) error {
	res, err := t.exec(`UPDATE install_keys SET revoked=1 WHERE id=?`, id)
	return mustAffect(res, err)
}
