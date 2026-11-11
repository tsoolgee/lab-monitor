package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"lab-monitor/internal/protocol"
)

// Paid printing: the print monitor (Windows) holds every job of the kiosk
// user and asks here before releasing it.

// ErrNoSession: printing outside a session is not allowed (nobody to charge).
var ErrNoSession = errors.New("no_session")

// PrintCharge is the server's answer.
type PrintCharge struct {
	Agorot  int64 `json:"agorot"`
	LeftAg  int64 `json:"left"`
	PerPage int64 `json:"per_page"`
}

// ChargePrint asks the server to charge sheets pages. Any error means: delete the job.
func (s *Station) ChargePrint(ctx context.Context, sheets int64, color bool, what string, started bool) (PrintCharge, error) {
	var r PrintCharge
	s.mu.Lock()
	sess, l := s.p.Session, s.link
	s.mu.Unlock()
	if sess == nil {
		return r, ErrNoSession
	}
	if l == nil {
		return r, ErrOffline
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	raw, err := l.request(ctx, protocol.MsgPrint, protocol.PrintBody{SessionID: sess.ID, Sheets: sheets, Color: color, What: what, Started: started})
	if err != nil {
		return r, err
	}
	json.Unmarshal(raw, &r)
	return r, nil
}

// Notice shows a short message from the station itself on the kiosk screen.
func (s *Station) Notice(text string) {
	s.mu.Lock()
	s.message = text
	s.messageID++
	s.messageLocal = true
	s.mu.Unlock()
	s.changed()
}

// PrintNotice is the text the user sees after a print job was handled.
func PrintNotice(sheets int64, r PrintCharge, err error) string {
	return PrintNoticeX(sheets, r, err, false)
}

// PrintNoticeX: started = the printer was already printing (nothing was cancelled).
func PrintNoticeX(sheets int64, r PrintCharge, err error, started bool) string {
	var re *RemoteError
	if started {
		if err == nil && r.Agorot > 0 {
			return fmt.Sprintf("הודפסו %d דפים, חויבו %.2f ₪. יתרה: %.2f ₪", sheets, float64(r.Agorot)/100, float64(r.LeftAg)/100)
		}
		return ""
	}
	switch {
	case err == nil && r.Agorot > 0:
		return fmt.Sprintf("ההדפסה אושרה: %d דפים, %.2f ₪. יתרה: %.2f ₪", sheets, float64(r.Agorot)/100, float64(r.LeftAg)/100)
	case err == nil:
		return ""
	case errors.Is(err, ErrNoSession):
		return "אפשר להדפיס רק אחרי כניסה למערכת. ההדפסה בוטלה"
	case errors.As(err, &re) && re.Code == "no_credit":
		return fmt.Sprintf("אין מספיק יתרה להדפסה של %d דפים. ההדפסה בוטלה. פנו לאחראי לטעינה", sheets)
	case errors.Is(err, ErrOffline):
		return "אין חיבור לשרת, אי אפשר לחייב הדפסה. ההדפסה בוטלה"
	}
	return "ההדפסה לא אושרה ובוטלה"
}
