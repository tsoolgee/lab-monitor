package store

// AppEvent is an allowed/blocked process start reported by a station.
type AppEvent struct {
	StationID string
	UserID    int64
	AppName   string
	Path      string
	Decision  string
	Reason    string
}

// AddAppEvent stores one app event.
func (t *Tx) AddAppEvent(e AppEvent) error {
	var uid any
	if e.UserID > 0 {
		uid = e.UserID
	}
	_, err := t.exec(`INSERT INTO app_events (station_id, user_id, ts, app_name, path, decision, reason) VALUES (?,?,?,?,?,?,?)`,
		e.StationID, uid, t.now, clip(e.AppName, 200), clip(e.Path, 1000), clip(e.Decision, 20), clip(e.Reason, 100))
	return err
}

// AddProxyLog stores one proxy decision.
func (t *Tx) AddProxyLog(stationID string, userID int64, dest, decision string, bytes int64) error {
	var uid any
	if userID > 0 {
		uid = userID
	}
	_, err := t.exec(`INSERT INTO proxy_logs (station_id, user_id, ts, dest, decision, bytes) VALUES (?,?,?,?,?,?)`,
		stationID, uid, t.now, clip(dest, 300), clip(decision, 20), bytes)
	return err
}

// PruneOld deletes log rows older than the retention settings (logs only;
// the ledger and the audit log are never pruned).
func (t *Tx) PruneOld() error {
	if err := t.PruneExpiredGrants(); err != nil {
		return err
	}
	days, err := t.SettingInt(SetRetainLogsDays)
	if err != nil {
		return err
	}
	cut := t.now - days*86400
	for _, q := range []string{
		`DELETE FROM app_events WHERE ts < ?`,
		`DELETE FROM proxy_logs WHERE ts < ?`,
		`DELETE FROM security_events WHERE ts < ? AND acked=1`,
		`DELETE FROM commands WHERE updated_at < ? AND status IN ('success','failed','expired')`,
	} {
		if _, err := t.exec(q, cut); err != nil {
			return err
		}
	}
	return nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Screenshot is a row of screenshots.
type Screenshot struct {
	ID        int64
	StationID string
	UserID    int64
	TS        int64
	File      string // relative to the data dir
	Bytes     int64
}

// AddScreenshot records a stored screenshot file.
func (t *Tx) AddScreenshot(stationID string, userID int64, file string, size int64) (int64, error) {
	var uid any
	if userID > 0 {
		uid = userID
	}
	res, err := t.exec(`INSERT INTO screenshots (station_id, user_id, ts, file, bytes) VALUES (?,?,?,?,?)`, stationID, uid, t.now, file, size)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// Screenshots lists the newest screenshots (all stations when stationID is "").
func (t *Tx) Screenshots(stationID string, limit int) ([]Screenshot, error) {
	q := `SELECT id, station_id, COALESCE(user_id,0), ts, file, bytes FROM screenshots`
	args := []any{}
	if stationID != "" {
		q += ` WHERE station_id=?`
		args = append(args, stationID)
	}
	rows, err := t.query(q+` ORDER BY id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Screenshot{}
	for rows.Next() {
		var s Screenshot
		if err := rows.Scan(&s.ID, &s.StationID, &s.UserID, &s.TS, &s.File, &s.Bytes); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ScreenshotByID loads one screenshot row.
func (t *Tx) ScreenshotByID(id int64) (Screenshot, error) {
	var s Screenshot
	err := t.queryRow(`SELECT id, station_id, COALESCE(user_id,0), ts, file, bytes FROM screenshots WHERE id=?`, id).
		Scan(&s.ID, &s.StationID, &s.UserID, &s.TS, &s.File, &s.Bytes)
	if err != nil {
		return s, ErrNotFound
	}
	return s, nil
}

// ExpiredScreenshots removes rows older than the retention setting and returns their files.
func (t *Tx) ExpiredScreenshots() ([]string, error) {
	days, err := t.SettingInt(SetRetainScreenshotDays)
	if err != nil {
		return nil, err
	}
	cut := t.now - days*86400
	rows, err := t.query(`SELECT file FROM screenshots WHERE ts < ?`, cut)
	if err != nil {
		return nil, err
	}
	var files []string
	for rows.Next() {
		var f string
		rows.Scan(&f)
		files = append(files, f)
	}
	rows.Close()
	_, err = t.exec(`DELETE FROM screenshots WHERE ts < ?`, cut)
	return files, err
}

// StartRemote / EndRemote record remote-control sessions.
func (t *Tx) StartRemote(id string, adminID int64, stationID, level string) error {
	_, err := t.exec(`INSERT INTO remote_sessions (id, admin_id, station_id, level, started_at) VALUES (?,?,?,?,?)`, id, adminID, stationID, level, t.now)
	return err
}

func (t *Tx) EndRemote(id string) error {
	_, err := t.exec(`UPDATE remote_sessions SET ended_at=? WHERE id=? AND ended_at IS NULL`, t.now, id)
	return err
}
