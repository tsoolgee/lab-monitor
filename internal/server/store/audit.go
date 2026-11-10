package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// Audit actor types.
const (
	ActorAdmin   = "admin"
	ActorStation = "station"
	ActorSystem  = "system"
	ActorUser    = "user"
)

// GenesisHash is prev_hash of the first audit row.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// AuditEntry is one audit row. Details is any JSON-marshalable value.
type AuditEntry struct {
	ID        int64
	TS        int64
	ActorType string
	ActorID   string
	Action    string
	Target    string
	Details   string // JSON
	SourceIP  string
	PrevHash  string
	Hash      string
}

// auditHash covers every field plus the previous hash, so editing, deleting or
// reordering any row breaks every hash after it (SEC-V6).
func auditHash(e AuditEntry) string {
	b, _ := json.Marshal([]any{e.ID, e.TS, e.ActorType, e.ActorID, e.Action, e.Target, e.Details, e.SourceIP, e.PrevHash})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Audit appends one entry to the chain inside this transaction.
func (t *Tx) Audit(actorType, actorID, action, target string, details any, sourceIP string) (AuditEntry, error) {
	d := "{}"
	if details != nil {
		b, err := json.Marshal(details)
		if err != nil {
			return AuditEntry{}, err
		}
		d = string(b)
	}
	e := AuditEntry{TS: t.now, ActorType: actorType, ActorID: actorID, Action: action, Target: target, Details: d, SourceIP: sourceIP}
	err := t.queryRow(`SELECT id, hash FROM audit_log ORDER BY id DESC LIMIT 1`).Scan(&e.ID, &e.PrevHash)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		e.ID, e.PrevHash = 0, GenesisHash
	case err != nil:
		return AuditEntry{}, err
	}
	e.ID++
	e.Hash = auditHash(e)
	_, err = t.exec(`INSERT INTO audit_log (id, ts, actor_type, actor_id, action, target, details, source_ip, prev_hash, hash)
		VALUES (?,?,?,?,?,?,?,?,?,?)`, e.ID, e.TS, e.ActorType, e.ActorID, e.Action, e.Target, e.Details, e.SourceIP, e.PrevHash, e.Hash)
	return e, err
}

// AuditBroken describes the first row where the chain fails.
type AuditBroken struct {
	ID     int64
	Reason string
}

func (b *AuditBroken) Error() string {
	return fmt.Sprintf("audit chain broken at id %d: %s", b.ID, b.Reason)
}

// VerifyAudit walks the whole chain. Returns the row count, or *AuditBroken.
func (t *Tx) VerifyAudit() (int64, error) {
	rows, err := t.query(`SELECT id, ts, actor_type, actor_id, action, target, details, source_ip, prev_hash, hash FROM audit_log ORDER BY id`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	prev, want := GenesisHash, int64(1)
	var n int64
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TS, &e.ActorType, &e.ActorID, &e.Action, &e.Target, &e.Details, &e.SourceIP, &e.PrevHash, &e.Hash); err != nil {
			return n, err
		}
		switch {
		case e.ID != want:
			return n, &AuditBroken{e.ID, fmt.Sprintf("gap: expected id %d", want)}
		case e.PrevHash != prev:
			return n, &AuditBroken{e.ID, "prev_hash does not match previous row"}
		case auditHash(e) != e.Hash:
			return n, &AuditBroken{e.ID, "row content does not match its hash"}
		}
		prev, want = e.Hash, want+1
		n++
	}
	return n, rows.Err()
}

// AuditPage returns entries newest-first, before beforeID (0 = from the end).
func (t *Tx) AuditPage(beforeID int64, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	if beforeID <= 0 {
		beforeID = 1 << 62
	}
	rows, err := t.query(`SELECT id, ts, actor_type, actor_id, action, target, details, source_ip, prev_hash, hash
		FROM audit_log WHERE id < ? ORDER BY id DESC LIMIT ?`, beforeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TS, &e.ActorType, &e.ActorID, &e.Action, &e.Target, &e.Details, &e.SourceIP, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// StationHistory returns a station's connection / session / alert entries, newest first.
func (t *Tx) StationHistory(stationID string, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := t.query(`SELECT id, ts, actor_type, actor_id, action, target, details, source_ip, prev_hash, hash
		FROM audit_log WHERE target=? ORDER BY id DESC LIMIT ?`, "station:"+stationID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.TS, &e.ActorType, &e.ActorID, &e.Action, &e.Target, &e.Details, &e.SourceIP, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
