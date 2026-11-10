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
