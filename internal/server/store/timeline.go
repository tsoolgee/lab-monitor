package store

import (
	"encoding/json"
	"sort"
)

// The activity log of one station, newest first: users logging in and out,
// leaving / returning to the kiosk, programs that ran or were blocked,
// commands, chat, printing, connections.

// TimelineItem is one line. Kind tells the panel how to show it; Detail is
// already a short human text where possible.
type TimelineItem struct {
	TS     int64  `json:"ts"`
	Kind   string `json:"kind"`
	User   string `json:"user,omitempty"`
	Detail string `json:"detail,omitempty"`
	Extra  string `json:"extra,omitempty"`
}

// StationTimeline collects everything that happened on a station since `since`.
func (t *Tx) StationTimeline(stationID string, since int64, limit int) ([]TimelineItem, error) {
	if limit <= 0 || limit > 2000 {
		limit = 500
	}
	var out []TimelineItem
	add := func(q string, args []any, scan func(rowScanner) (TimelineItem, error)) error {
		rows, err := t.query(q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			it, err := scan(rows)
			if err != nil {
				return err
			}
			if it.Kind != "" {
				out = append(out, it)
			}
		}
		return rows.Err()
	}
	names := map[int64]string{}
	name := func(id int64) string {
		if id == 0 {
			return ""
		}
		if n, ok := names[id]; ok {
			return n
		}
		n := ""
		if u, err := t.UserByID(id); err == nil {
			n = u.DisplayName
		}
		names[id] = n
		return n
	}

	// sessions: logged in, entered the computer, logged out
	type sess struct {
		uid                 int64
		started             int64
		entered, ended      *int64
		reason              string
		seconds, costAgorot int64
	}
	var ss []sess
	if err := add(`SELECT user_id, started_at, entered_at, ended_at, COALESCE(end_reason,''), seconds_used, cost_agorot
		FROM sessions WHERE station_id=? AND (started_at>=? OR ended_at>=? OR ended_at IS NULL) ORDER BY started_at DESC LIMIT ?`,
		[]any{stationID, since, since, limit}, func(r rowScanner) (TimelineItem, error) {
			var s sess
			err := r.Scan(&s.uid, &s.started, &s.entered, &s.ended, &s.reason, &s.seconds, &s.costAgorot)
			ss = append(ss, s)
			return TimelineItem{}, err
		}); err != nil {
		return nil, err
	}
	for _, s := range ss {
		u := name(s.uid)
		if s.started >= since {
			out = append(out, TimelineItem{TS: s.started, Kind: "login", User: u})
		}
		if s.entered != nil && *s.entered >= since && *s.entered > s.started {
			out = append(out, TimelineItem{TS: *s.entered, Kind: "enter", User: u})
		}
		if s.ended != nil && *s.ended >= since {
			b, _ := json.Marshal(map[string]int64{"seconds": s.seconds, "agorot": s.costAgorot})
			out = append(out, TimelineItem{TS: *s.ended, Kind: "logout", User: u, Detail: s.reason, Extra: string(b)})
		}
	}

	// programs: started / closed / blocked
	if err := add(`SELECT ts, COALESCE(user_id,0), app_name, path, decision, reason FROM app_events
		WHERE station_id=? AND ts>=? ORDER BY ts DESC LIMIT ?`, []any{stationID, since, limit},
		func(r rowScanner) (TimelineItem, error) {
			var it TimelineItem
			var uid int64
			var app, path, dec, reason string
			err := r.Scan(&it.TS, &uid, &app, &path, &dec, &reason)
			it.User, it.Detail, it.Extra = name(uid), app, reason
			switch dec {
			case "started":
				it.Kind = "app_start"
			case "ended":
				it.Kind = "app_end"
			case "blocked":
				it.Kind = "app_blocked"
			}
			return it, err
		}); err != nil {
		return nil, err
	}

	// security: left / returned to the kiosk, wrong exit password, integrity...
	if err := add(`SELECT ts, kind, details FROM security_events WHERE station_id=? AND ts>=? ORDER BY ts DESC LIMIT ?`,
		[]any{stationID, since, limit}, func(r rowScanner) (TimelineItem, error) {
			var it TimelineItem
			err := r.Scan(&it.TS, &it.Detail, &it.Extra)
			it.Kind = "security"
			return it, err
		}); err != nil {
		return nil, err
	}

	// commands from the panel
	if err := add(`SELECT issued_at, type, status, result, issued_by FROM commands WHERE station_id=? AND issued_at>=? ORDER BY issued_at DESC LIMIT ?`,
		[]any{stationID, since, limit}, func(r rowScanner) (TimelineItem, error) {
			var it TimelineItem
			var status, result, by string
			err := r.Scan(&it.TS, &it.Detail, &status, &result, &by)
			b, _ := json.Marshal(map[string]string{"status": status, "result": clip(result, 300), "by": by})
			it.Kind, it.Extra = "command", string(b)
			return it, err
		}); err != nil {
		return nil, err
	}

	// chat
	if err := add(`SELECT ts, from_admin, author, text FROM chat_messages WHERE station_id=? AND ts>=? ORDER BY id DESC LIMIT ?`,
		[]any{stationID, since, limit}, func(r rowScanner) (TimelineItem, error) {
			var it TimelineItem
			var fa int64
			err := r.Scan(&it.TS, &fa, &it.User, &it.Detail)
			it.Kind = "chat_user"
			if fa != 0 {
				it.Kind = "chat_admin"
			}
			return it, err
		}); err != nil {
		return nil, err
	}

	// printing, connections and remote control (audit log)
	if err := add(`SELECT ts, action, details FROM audit_log WHERE ts>=? AND (
			(actor_type='station' AND actor_id=? AND action='print.charge') OR
			(target=? AND action IN ('station.connected','station.disconnected','remote.start','remote.stop','station.quarantine')))
		ORDER BY id DESC LIMIT ?`, []any{since, stationID, "station:" + stationID, limit},
		func(r rowScanner) (TimelineItem, error) {
			var it TimelineItem
			var action string
			err := r.Scan(&it.TS, &action, &it.Extra)
			it.Kind = map[string]string{"print.charge": "print", "station.connected": "connected", "station.disconnected": "disconnected",
				"remote.start": "remote_start", "remote.stop": "remote_stop", "station.quarantine": "quarantine"}[action]
			return it, err
		}); err != nil {
		return nil, err
	}

	sort.SliceStable(out, func(i, j int) bool { return out[i].TS > out[j].TS })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

type rowScanner interface{ Scan(...any) error }
