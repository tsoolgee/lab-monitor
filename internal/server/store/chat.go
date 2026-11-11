package store

import "strings"

// Chat with a station: the admin's messages (SendMessage) and the user's
// replies from the kiosk screen, one thread per station.

// ChatMessage is one line of the thread.
type ChatMessage struct {
	ID        int64  `json:"id"`
	StationID string `json:"station_id"`
	TS        int64  `json:"ts"`
	FromAdmin bool   `json:"from_admin"`
	Author    string `json:"author"`
	Text      string `json:"text"`
	UserID    int64  `json:"user_id,omitempty"`
}

// AddChat stores a line (text trimmed, at most 2000 characters).
func (t *Tx) AddChat(stationID string, fromAdmin bool, author, text string) (int64, error) {
	return t.AddChatU(stationID, 0, fromAdmin, author, text)
}

// AddChatU stores a line of the conversation with a user (userID 0 = only the station).
func (t *Tx) AddChatU(stationID string, userID int64, fromAdmin bool, author, text string) (int64, error) {
	text = strings.TrimSpace(text)
	if r := []rune(text); len(r) > 2000 {
		text = string(r[:2000])
	}
	var uid any
	if userID > 0 {
		uid = userID
	}
	res, err := t.exec(`INSERT INTO chat_messages (station_id, ts, from_admin, author, text, user_id) VALUES (?,?,?,?,?,?)`,
		stationID, t.now, boolInt(fromAdmin), author, text, uid)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListChat returns the newest `limit` lines of a station's thread, oldest first.
func (t *Tx) ListChat(stationID string, limit int) ([]ChatMessage, error) {
	return t.chatRows(`SELECT id, station_id, ts, from_admin, author, text, COALESCE(user_id,0) FROM
		(SELECT * FROM chat_messages WHERE station_id=? ORDER BY id DESC LIMIT ?) ORDER BY id`, stationID, limit)
}

// ListUserChat: the conversation with a user (from every station), oldest first.
func (t *Tx) ListUserChat(userID int64, limit int) ([]ChatMessage, error) {
	return t.chatRows(`SELECT id, station_id, ts, from_admin, author, text, COALESCE(user_id,0) FROM
		(SELECT * FROM chat_messages WHERE user_id=? ORDER BY id DESC LIMIT ?) ORDER BY id`, userID, limit)
}

// ChatThread is one user's conversation in the panel's list.
type ChatThread struct {
	UserID      int64  `json:"user_id"`
	DisplayName string `json:"display_name"`
	NationalID  string `json:"national_id"`
	StationID   string `json:"station_id"` // where the last line was
	LastTS      int64  `json:"last_ts"`
	LastText    string `json:"last_text"`
	LastFromAdm bool   `json:"last_from_admin"`
	Count       int64  `json:"count"`
	Waiting     int64  `json:"waiting"` // the user's lines after the administrator's last answer
}

// ChatThreads lists the conversations with users, the latest first.
func (t *Tx) ChatThreads(limit int) ([]ChatThread, error) {
	rows, err := t.query(`SELECT c.user_id, COALESCE(u.display_name,''), COALESCE(u.national_id,''), l.station_id, l.ts, l.text, l.from_admin, c.n,
		(SELECT COUNT(*) FROM chat_messages w WHERE w.user_id=c.user_id AND w.from_admin=0 AND w.id >
			COALESCE((SELECT MAX(id) FROM chat_messages a WHERE a.user_id=c.user_id AND a.from_admin=1), 0))
		FROM (SELECT user_id, COUNT(*) n, MAX(id) last FROM chat_messages WHERE user_id IS NOT NULL GROUP BY user_id) c
		JOIN chat_messages l ON l.id = c.last
		LEFT JOIN users u ON u.id = c.user_id
		ORDER BY l.id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ChatThread{}
	for rows.Next() {
		var x ChatThread
		var fa int64
		if err := rows.Scan(&x.UserID, &x.DisplayName, &x.NationalID, &x.StationID, &x.LastTS, &x.LastText, &fa, &x.Count, &x.Waiting); err != nil {
			return nil, err
		}
		x.LastFromAdm = fa != 0
		out = append(out, x)
	}
	return out, rows.Err()
}

func (t *Tx) chatRows(q string, args ...any) ([]ChatMessage, error) {
	rows, err := t.query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ChatMessage{}
	for rows.Next() {
		var m ChatMessage
		var fa int64
		if err := rows.Scan(&m.ID, &m.StationID, &m.TS, &fa, &m.Author, &m.Text, &m.UserID); err != nil {
			return nil, err
		}
		m.FromAdmin = fa != 0
		out = append(out, m)
	}
	return out, rows.Err()
}
