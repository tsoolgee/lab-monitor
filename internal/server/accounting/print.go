package accounting

import (
	"context"
	"errors"
	"fmt"

	"lab-monitor/internal/server/store"
)

// Printing is paid from the credit: the station holds every print job of the
// kiosk user, asks here, and releases the job only when it was charged.

// ErrNoCredit: not enough credit (plus the allowed debt) for the print job.
var ErrNoCredit = errors.New("no_credit")

// PrintResult is the answer to the station.
type PrintResult struct {
	Agorot  int64 `json:"agorot"`   // charged
	LeftAg  int64 `json:"left"`     // credit after the charge (may be below 0, down to the debt limit)
	PerPage int64 `json:"per_page"` // price of one page
}

// ChargePrint charges sheets pages (pages x copies) of a job printed in an open
// session on stationID. Nothing is charged when printing is free.
func (e *Engine) ChargePrint(ctx context.Context, sessionID, stationID string, sheets int64, color bool, what string) (PrintResult, error) {
	return e.ChargePrintX(ctx, sessionID, stationID, sheets, color, what, false)
}

// ChargePrintX: started = the printer already printed it, so it is charged even
// beyond the debt limit (the station could not hold it).
func (e *Engine) ChargePrintX(ctx context.Context, sessionID, stationID string, sheets int64, color bool, what string, started bool) (PrintResult, error) {
	var r PrintResult
	if sheets <= 0 || sheets > 5000 {
		return r, errors.New("bad_pages")
	}
	err := e.st.WithTx(ctx, func(t *store.Tx) error {
		c, err := loadCfg(t)
		if err != nil {
			return err
		}
		s, err := e.mustOpen(t, sessionID, stationID)
		if err != nil {
			return err
		}
		price, err := t.SettingInt(store.SetPrintPageAgorot)
		if err != nil {
			return err
		}
		if color {
			if cp, err := t.SettingInt(store.SetPrintColorPageAgorot); err == nil && cp > 0 {
				price = cp
			}
		}
		u, err := t.UserByID(s.UserID)
		if err != nil {
			return err
		}
		r.PerPage = price
		r.LeftAg = u.CreditAgorot
		cost := sheets * price
		if cost == 0 {
			return nil
		}
		if !started && u.CreditAgorot+maxDebt(t, c, u) < cost {
			return ErrNoCredit
		}
		note := fmt.Sprintf("הדפסה: %d דפים", sheets)
		if color {
			note += " בצבע"
		}
		if what != "" {
			note += " · " + what
		}
		if r2 := []rune(note); len(r2) > 200 {
			note = string(r2[:200])
		}
		if _, err := t.ApplyLedger(store.LedgerEntry{UserID: u.ID, SessionID: s.SessionID, DeltaAgorot: -cost,
			Reason: store.ReasonUsage, Note: note}); err != nil {
			return err
		}
		r.Agorot, r.LeftAg = cost, u.CreditAgorot-cost
		_, err = t.Audit(store.ActorStation, stationID, "print.charge", "user:"+fmt.Sprint(u.ID),
			map[string]any{"sheets": sheets, "color": color, "agorot": cost, "what": what}, "")
		return err
	})
	return r, err
}
