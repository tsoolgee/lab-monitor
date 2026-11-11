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
}

// AddChat stores a line (text trimmed, at most 2000 characters).
func (t *Tx) AddChat(stationID string, fromAdmin bool, author, text string) (int64, error) {
	text = strings.TrimSpace(text)
	if r := []rune(text); len(r) > 2000 {
		text = string(r[:2000])
	}
	res, err := t.exec(`INSERT INTO chat_messages (station_id, ts, from_admin, author, text) VALUES (?,?,?,?,?)`,
		stationID, t.now, boolInt(fromAdmin), author, text)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListChat returns the newest `limit` lines of a station's thread, oldest first.
func (t *Tx) ListChat(stationID string, limit int) ([]ChatMessage, error) {
	rows, err := t.query(`SELECT id, station_id, ts, from_admin, author, text FROM
		(SELECT * FROM chat_messages WHERE station_id=? ORDER BY id DESC LIMIT ?) ORDER BY id`, stationID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ChatMessage{}
	for rows.Next() {
		var m ChatMessage
		var fa int64
		if err := rows.Scan(&m.ID, &m.StationID, &m.TS, &fa, &m.Author, &m.Text); err != nil {
			return nil, err
		}
		m.FromAdmin = fa != 0
		out = append(out, m)
	}
	return out, rows.Err()
}
