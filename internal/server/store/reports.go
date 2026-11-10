package store

// Reports (item 4). Times are unix seconds; [from, to).

// UserUsage is one row of the usage report.
type UserUsage struct {
	UserID      int64  `json:"user_id"`
	NationalID  string `json:"national_id"`
	Name        string `json:"name"`
	Sessions    int64  `json:"sessions"`
	Seconds     int64  `json:"seconds"`
	CostAgorot  int64  `json:"cost_agorot"`
	LastSession int64  `json:"last_session"`
}

// UsageByUser sums billable time and sessions per user.
func (t *Tx) UsageByUser(from, to int64) ([]UserUsage, error) {
	rows, err := t.query(`SELECT u.id, u.national_id, u.display_name,
		(SELECT COUNT(*) FROM sessions s WHERE s.user_id=u.id AND s.started_at>=? AND s.started_at<?),
		(SELECT COALESCE(SUM(seconds),0) FROM usage_log l WHERE l.user_id=u.id AND l.ts>=? AND l.ts<?),
		(SELECT COALESCE(SUM(cost_agorot),0) FROM sessions s WHERE s.user_id=u.id AND s.started_at>=? AND s.started_at<?),
		(SELECT COALESCE(MAX(started_at),0) FROM sessions s WHERE s.user_id=u.id AND s.started_at>=? AND s.started_at<?)
		FROM users u ORDER BY 5 DESC, u.display_name`, from, to, from, to, from, to, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UserUsage{}
	for rows.Next() {
		var r UserUsage
		if err := rows.Scan(&r.UserID, &r.NationalID, &r.Name, &r.Sessions, &r.Seconds, &r.CostAgorot, &r.LastSession); err != nil {
			return nil, err
		}
		if r.Sessions > 0 || r.Seconds > 0 {
			out = append(out, r)
		}
	}
	return out, rows.Err()
}

// StationUsage is one row of the station report.
type StationUsage struct {
	StationID string `json:"station_id"`
	Name      string `json:"name"`
	Sessions  int64  `json:"sessions"`
	Seconds   int64  `json:"seconds"`
	Users     int64  `json:"users"`
}

// UsageByStation sums sessions per station.
func (t *Tx) UsageByStation(from, to int64) ([]StationUsage, error) {
	rows, err := t.query(`SELECT st.station_id, st.display_name, COUNT(s.session_id), COALESCE(SUM(s.seconds_used),0), COUNT(DISTINCT s.user_id)
		FROM stations st LEFT JOIN sessions s ON s.station_id=st.station_id AND s.started_at>=? AND s.started_at<?
		GROUP BY st.station_id ORDER BY 4 DESC, st.station_id`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StationUsage{}
	for rows.Next() {
		var r StationUsage
		if err := rows.Scan(&r.StationID, &r.Name, &r.Sessions, &r.Seconds, &r.Users); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UsagePoints returns (ts, seconds) usage samples, for the hourly occupancy chart.
func (t *Tx) UsagePoints(from, to int64) ([][2]int64, error) {
	rows, err := t.query(`SELECT ts, seconds FROM usage_log WHERE ts>=? AND ts<?`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out [][2]int64
	for rows.Next() {
		var p [2]int64
		if err := rows.Scan(&p[0], &p[1]); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// AppCount is one row of the blocked-programs report.
type AppCount struct {
	AppName string `json:"app_name"`
	Path    string `json:"path"`
	Count   int64  `json:"count"`
	Users   int64  `json:"users"`
	Last    int64  `json:"last"`
}

// BlockedApps counts programs the stations closed.
func (t *Tx) BlockedApps(from, to int64) ([]AppCount, error) {
	rows, err := t.query(`SELECT app_name, path, COUNT(*), COUNT(DISTINCT user_id), MAX(ts) FROM app_events
		WHERE ts>=? AND ts<? AND decision='blocked' GROUP BY lower(path) ORDER BY 3 DESC LIMIT 200`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AppCount{}
	for rows.Next() {
		var r AppCount
		if err := rows.Scan(&r.AppName, &r.Path, &r.Count, &r.Users, &r.Last); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
