package store

import (
	"database/sql"
	"errors"
	"strings"
)

// Command statuses (FR-C6).
const (
	CmdQueued  = "queued"
	CmdSent    = "sent"
	CmdAck     = "ack"
	CmdRunning = "running"
	CmdSuccess = "success"
	CmdFailed  = "failed"
	CmdExpired = "expired"
)

// CommandRow is a queued/sent command.
type CommandRow struct {
	CommandID string
	StationID string
	Type      string
	Params    string
	IssuedBy  string
	IssuedAt  int64
	ExpiresAt int64
	Status    string
	Result    string
	UpdatedAt int64
}

const cmdCols = `command_id, station_id, type, params, issued_by, issued_at, expires_at, status, result, updated_at`

func scanCmd(r interface{ Scan(...any) error }) (CommandRow, error) {
	var c CommandRow
	err := r.Scan(&c.CommandID, &c.StationID, &c.Type, &c.Params, &c.IssuedBy, &c.IssuedAt, &c.ExpiresAt, &c.Status, &c.Result, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

// InsertCommand queues a command.
func (t *Tx) InsertCommand(c CommandRow) error {
	if c.Params == "" {
		c.Params = "{}"
	}
	_, err := t.exec(`INSERT INTO commands (`+cmdCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)`, c.CommandID, c.StationID, c.Type,
		c.Params, c.IssuedBy, c.IssuedAt, c.ExpiresAt, CmdQueued, "", t.now)
	return err
}

// CommandByID loads one command.
func (t *Tx) CommandByID(id string) (CommandRow, error) {
	return scanCmd(t.queryRow(`SELECT `+cmdCols+` FROM commands WHERE command_id=?`, id))
}

// PendingCommands returns commands for a station that still need delivery or an ACK, oldest first.
func (t *Tx) PendingCommands(stationID string) ([]CommandRow, error) {
	return t.cmds(`WHERE station_id=? AND status IN ('queued','sent') AND expires_at>=? ORDER BY issued_at`, stationID, t.now)
}

// RecentCommands returns the newest commands (all stations when stationID is "").
func (t *Tx) RecentCommands(stationID string, limit int) ([]CommandRow, error) {
	if stationID == "" {
		return t.cmds(`ORDER BY issued_at DESC LIMIT ?`, limit)
	}
	return t.cmds(`WHERE station_id=? ORDER BY issued_at DESC LIMIT ?`, stationID, limit)
}

func (t *Tx) cmds(q string, args ...any) ([]CommandRow, error) {
	rows, err := t.query(`SELECT `+cmdCols+` FROM commands `+q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CommandRow
	for rows.Next() {
		c, err := scanCmd(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

var cmdOrder = map[string]int{CmdQueued: 0, CmdSent: 1, CmdAck: 2, CmdRunning: 3, CmdSuccess: 4, CmdFailed: 4, CmdExpired: 4}

// SetCommandStatus moves a command forward (never backwards, never out of a final state).
// The command must belong to stationID ("" = any, for the server itself).
func (t *Tx) SetCommandStatus(id, stationID, status, result string) error {
	c, err := t.CommandByID(id)
	if err != nil {
		return err
	}
	if stationID != "" && c.StationID != stationID {
		return ErrNotFound
	}
	if _, ok := cmdOrder[status]; !ok {
		return errors.New("bad status")
	}
	if cmdOrder[status] < cmdOrder[c.Status] || cmdOrder[c.Status] == 4 {
		return nil
	}
	if len(result) > 4000 {
		result = result[:4000]
	}
	_, err = t.exec(`UPDATE commands SET status=?, result=?, updated_at=? WHERE command_id=?`, status, strings.ToValidUTF8(result, ""), t.now, id)
	return err
}

// ExpireCommands marks undelivered/unfinished commands past expires_at as expired.
func (t *Tx) ExpireCommands() (int64, error) {
	res, err := t.exec(`UPDATE commands SET status='expired', updated_at=? WHERE status IN ('queued','sent','ack','running') AND expires_at<?`, t.now, t.now)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// AddSecurityEvent records an alert (FR-T4).
func (t *Tx) AddSecurityEvent(stationID, kind, severity, details string) error {
	if details == "" {
		details = "{}"
	}
	_, err := t.exec(`INSERT INTO security_events (station_id, ts, kind, severity, details) VALUES (?,?,?,?,?)`, stationID, t.now, kind, severity, details)
	return err
}

// SecurityEvent is a row of security_events.
type SecurityEvent struct {
	ID        int64
	StationID string
	TS        int64
	Kind      string
	Severity  string
	Details   string
	Acked     bool
}

// RecentSecurityEvents returns the newest alerts.
func (t *Tx) RecentSecurityEvents(onlyUnacked bool, limit int) ([]SecurityEvent, error) {
	return t.SecurityEventsBetween(onlyUnacked, 0, 0, limit)
}

// SecurityEventsBetween: alerts from..to (unix seconds, inclusive; 0 = no limit), newest first.
func (t *Tx) SecurityEventsBetween(onlyUnacked bool, from, to int64, limit int) ([]SecurityEvent, error) {
	q := `SELECT id, station_id, ts, kind, severity, details, acked FROM security_events WHERE 1=1`
	args := []any{}
	if onlyUnacked {
		q += ` AND acked=0`
	}
	if from > 0 {
		q += ` AND ts>=?`
		args = append(args, from)
	}
	if to > 0 {
		q += ` AND ts<=?`
		args = append(args, to)
	}
	rows, err := t.query(q+` ORDER BY id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecurityEvent
	for rows.Next() {
		var e SecurityEvent
		var a int64
		if err := rows.Scan(&e.ID, &e.StationID, &e.TS, &e.Kind, &e.Severity, &e.Details, &a); err != nil {
			return nil, err
		}
		e.Acked = a != 0
		out = append(out, e)
	}
	return out, rows.Err()
}

// AckSecurityEvent marks an alert handled.
func (t *Tx) AckSecurityEvent(id int64) error {
	res, err := t.exec(`UPDATE security_events SET acked=1 WHERE id=?`, id)
	return mustAffect(res, err)
}

// MarkCommandSent records a (re)delivery attempt.
func (t *Tx) MarkCommandSent(id string) error {
	_, err := t.exec(`UPDATE commands SET status='sent', updated_at=? WHERE command_id=? AND status IN ('queued','sent')`, t.now, id)
	return err
}
