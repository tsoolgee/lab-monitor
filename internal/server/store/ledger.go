package store

import (
	"database/sql"
	"errors"
	"fmt"
)

// Ledger reasons (FR-ACC4).
const (
	ReasonTopup  = "topup"
	ReasonUsage  = "usage"
	ReasonRefund = "refund"
	ReasonAdjust = "adjust"
	ReasonImport = "import"
)

var validReasons = map[string]bool{ReasonTopup: true, ReasonUsage: true, ReasonRefund: true, ReasonAdjust: true, ReasonImport: true}

// LedgerEntry is one balance change. Deltas are signed.
type LedgerEntry struct {
	ID          int64
	UserID      int64
	SessionID   string
	DeltaTime   int64 // seconds
	DeltaAgorot int64
	Reason      string
	AdminID     *int64
	Note        string
	IdemKey     string // optional; same key twice = applied once (FR-A1)
	CreatedAt   int64
}

// ApplyResult tells the caller what happened.
type ApplyResult struct {
	EntryID   int64
	Duplicate bool  // the idempotency key was already used; nothing changed
	TimeSec   int64 // balance after
	Agorot    int64
}

// ApplyLedger appends e and moves the user's balance in the same transaction.
// A change that would make either balance negative fails with ErrInsufficient
// and changes nothing (no negative balance, FR-ACC1).
//
// Usage charges that may exceed the balance should use ChargeUpTo instead.
func (t *Tx) ApplyLedger(e LedgerEntry) (ApplyResult, error) {
	if !validReasons[e.Reason] {
		return ApplyResult{}, fmt.Errorf("bad ledger reason %q", e.Reason)
	}
	if e.DeltaTime == 0 && e.DeltaAgorot == 0 {
		return ApplyResult{}, errors.New("empty ledger entry")
	}
	if e.IdemKey != "" {
		var id, uid, dt, da int64
		err := t.queryRow(`SELECT id, user_id, delta_time_sec, delta_agorot FROM ledger WHERE idem_key=?`, e.IdemKey).Scan(&id, &uid, &dt, &da)
		if err == nil {
			if uid != e.UserID || dt != e.DeltaTime || da != e.DeltaAgorot {
				return ApplyResult{}, fmt.Errorf("idempotency key reused for a different change: %w", ErrConflict)
			}
			r := ApplyResult{EntryID: id, Duplicate: true}
			err = t.queryRow(`SELECT remaining_time_sec, credit_agorot FROM users WHERE id=?`, uid).Scan(&r.TimeSec, &r.Agorot)
			return r, err
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return ApplyResult{}, err
		}
	}
	if e.DeltaAgorot < 0 && e.Reason != ReasonUsage {
		// only billing (usage, with its own debt limit) may take the credit below 0
		var have int64
		if err := t.queryRow(`SELECT credit_agorot FROM users WHERE id=?`, e.UserID).Scan(&have); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ApplyResult{}, ErrNotFound
			}
			return ApplyResult{}, err
		}
		if have+e.DeltaAgorot < 0 {
			return ApplyResult{}, ErrInsufficient
		}
	}
	var r ApplyResult
	err := t.queryRow(`UPDATE users SET remaining_time_sec = remaining_time_sec + ?, credit_agorot = credit_agorot + ?,
		updated_at=? WHERE id=? RETURNING remaining_time_sec, credit_agorot`,
		e.DeltaTime, e.DeltaAgorot, t.now, e.UserID).Scan(&r.TimeSec, &r.Agorot)
	if errors.Is(err, sql.ErrNoRows) {
		return ApplyResult{}, ErrNotFound
	}
	if isCheck(err) {
		return ApplyResult{}, ErrInsufficient
	}
	if err != nil {
		return ApplyResult{}, err
	}
	res, err := t.exec(`INSERT INTO ledger (user_id, session_id, delta_time_sec, delta_agorot, reason, admin_id, note, idem_key, created_at)
		VALUES (?,?,?,?,?,?,?,?,?)`, e.UserID, nullStr(e.SessionID), e.DeltaTime, e.DeltaAgorot, e.Reason,
		nullInt(e.AdminID), e.Note, nullStr(e.IdemKey), t.now)
	if err != nil {
		return ApplyResult{}, err
	}
	r.EntryID, err = res.LastInsertId()
	return r, err
}

// ChargeUpTo takes up to wantSec seconds and wantAgorot from the user, clamped to
// what is left, and records it as usage. Returns what was actually taken.
// A zero charge writes nothing.
func (t *Tx) ChargeUpTo(userID int64, sessionID string, wantSec, wantAgorot int64, note string) (tookSec, tookAgorot int64, err error) {
	return t.ChargeUpToDebt(userID, sessionID, wantSec, wantAgorot, 0, note)
}

// ChargeUpToDebt is ChargeUpTo where the credit may go down to -maxDebt.
func (t *Tx) ChargeUpToDebt(userID int64, sessionID string, wantSec, wantAgorot, maxDebt int64, note string) (tookSec, tookAgorot int64, err error) {
	if wantSec < 0 || wantAgorot < 0 {
		return 0, 0, errors.New("negative charge")
	}
	var haveSec, haveAg int64
	if err := t.queryRow(`SELECT remaining_time_sec, credit_agorot FROM users WHERE id=?`, userID).Scan(&haveSec, &haveAg); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, 0, ErrNotFound
		}
		return 0, 0, err
	}
	tookSec, tookAgorot = min(wantSec, haveSec), max(0, min(wantAgorot, haveAg+maxDebt))
	if tookSec == 0 && tookAgorot == 0 {
		return 0, 0, nil
	}
	_, err = t.ApplyLedger(LedgerEntry{UserID: userID, SessionID: sessionID, DeltaTime: -tookSec,
		DeltaAgorot: -tookAgorot, Reason: ReasonUsage, Note: note})
	return tookSec, tookAgorot, err
}

// LedgerForUser returns the newest entries first (limit <= 0 means all).
func (t *Tx) LedgerForUser(userID int64, limit int) ([]LedgerEntry, error) {
	q := `SELECT id, user_id, COALESCE(session_id,''), delta_time_sec, delta_agorot, reason, admin_id, note,
		COALESCE(idem_key,''), created_at FROM ledger WHERE user_id=? ORDER BY id DESC`
	args := []any{userID}
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := t.query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LedgerEntry
	for rows.Next() {
		var e LedgerEntry
		var admin sql.NullInt64
		if err := rows.Scan(&e.ID, &e.UserID, &e.SessionID, &e.DeltaTime, &e.DeltaAgorot, &e.Reason, &admin,
			&e.Note, &e.IdemKey, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.AdminID = ptr(admin)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Mismatch is a user whose stored balance differs from the ledger sum.
type Mismatch struct {
	UserID               int64
	StoredSec, LedgerSec int64
	StoredAg, LedgerAg   int64
}

// ReconcileBalances checks every user's balance against the sum of their ledger (FR-ACC4).
func (t *Tx) ReconcileBalances() ([]Mismatch, error) {
	rows, err := t.query(`SELECT u.id, u.remaining_time_sec, COALESCE(SUM(l.delta_time_sec),0), u.credit_agorot,
		COALESCE(SUM(l.delta_agorot),0) FROM users u LEFT JOIN ledger l ON l.user_id=u.id GROUP BY u.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Mismatch
	for rows.Next() {
		var m Mismatch
		if err := rows.Scan(&m.UserID, &m.StoredSec, &m.LedgerSec, &m.StoredAg, &m.LedgerAg); err != nil {
			return nil, err
		}
		if m.StoredSec != m.LedgerSec || m.StoredAg != m.LedgerAg {
			out = append(out, m)
		}
	}
	return out, rows.Err()
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}
