package hub

import (
	"context"
	"errors"
	"fmt"
	"unicode/utf8"

	"strings"

	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/passwd"
	"lab-monitor/internal/server/store"
)

// Kiosk exit password (task T-05).
//
// There are three ways it changes, and the station always ends up with the newest:
//  1. an admin sets it in the panel, for all stations or for one (SetExitPassword);
//  2. the station receives it in its signed policy every time it connects —
//     that is, on every boot — and on every policy refresh;
//  3. someone who knows the current password changes it with the local admin
//     tool on the station; the service sends only the new hash and the server
//     stores it as that station's override (stationExitPassword).
//
// Newest wins: a local change is kept until an admin sets a newer one (global or
// for that station). Only argon2id hashes are stored or sent, never the password.

// ExitHashMin is the weakest hash accepted from a station. Tests lower it.
var ExitHashMin = passwd.Strong

// ExitHashParams are used when the server hashes an admin-supplied password.
var ExitHashParams = passwd.Strong

// MinExitPasswordLen is the minimum length of a new exit password.
const MinExitPasswordLen = 6

var ErrExitPasswordTooShort = fmt.Errorf("exit password must be at least %d characters", MinExitPasswordLen)

// SetExitPassword sets the exit password from the admin panel. scope is
// store.ExitScopeAll or a station ID. Affected connected stations get a new
// policy immediately.
func (h *Hub) SetExitPassword(ctx context.Context, scope, password, adminID, sourceIP string) error {
	if utf8.RuneCountInString(password) < MinExitPasswordLen {
		return ErrExitPasswordTooShort
	}
	hash, err := passwd.Hash(password, ExitHashParams)
	if err != nil {
		return err
	}
	err = h.st.WithTx(ctx, func(t *store.Tx) error {
		if err := t.SetExitPassword(scope, hash, t.Now(), "admin:"+adminID, store.ExitSourceAdmin); err != nil {
			return err
		}
		_, err := t.Audit(store.ActorAdmin, adminID, "exit_password.set", "scope:"+scope, nil, sourceIP)
		return err
	})
	if err != nil {
		return err
	}
	h.refreshScope(scope)
	return nil
}

// ClearStationExitPassword drops a station's override so it uses the global password again.
func (h *Hub) ClearStationExitPassword(ctx context.Context, stationID, adminID, sourceIP string) error {
	err := h.st.WithTx(ctx, func(t *store.Tx) error {
		if err := t.ClearExitPassword(stationID); err != nil {
			return err
		}
		_, err := t.Audit(store.ActorAdmin, adminID, "exit_password.cleared", "station:"+stationID, nil, sourceIP)
		return err
	})
	if err != nil {
		return err
	}
	h.refreshScope(stationID)
	return nil
}

func (h *Hub) refreshScope(scope string) {
	if scope == store.ExitScopeAll {
		h.RefreshPolicy("")
	} else {
		h.RefreshPolicy(strings.TrimPrefix(scope, store.LocalPrefix))
	}
}

// stationExitPassword stores a local change reported by a station.
// Returns an error code for the station, or "" when accepted.
func (h *Hub) stationExitPassword(c *conn, b protocol.ExitPasswordBody) (string, error) {
	if err := passwd.CheckHash(b.Hash, ExitHashMin); err != nil {
		return "weak_hash", nil
	}
	code := ""
	err := h.st.WithTx(c.ctx, func(t *store.Tx) error {
		setAt := b.SetAt
		if setAt > t.Now() || setAt <= 0 {
			setAt = t.Now() // never trust a station clock that is ahead
		}
		cur, err := t.LocalExitPasswordFor(c.stationID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err == nil && cur.SetAt >= setAt {
			code = "stale" // the local password was changed from the panel after this; the station gets that one
			return nil
		}
		by := b.SetBy
		if len(by) > 100 {
			by = by[:100]
		}
		if err := t.SetExitPassword(store.LocalScope(c.stationID), b.Hash, setAt, "station:"+c.stationID+" "+by, store.ExitSourceStation); err != nil {
			return err
		}
		if err := t.AddSecurityEvent(c.stationID, "exit_password_changed_locally", "info", "{}"); err != nil {
			return err
		}
		_, err = t.Audit(store.ActorStation, c.stationID, "exit_password.set_locally", "station:"+c.stationID,
			map[string]any{"set_by": by, "set_at": setAt}, c.ip)
		return err
	})
	if err == nil && code == "" {
		h.publish(Event{Kind: "alert", StationID: c.stationID, Detail: "exit_password_changed_locally"})
	}
	return code, err
}
