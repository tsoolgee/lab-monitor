package hub

import (
	"time"

	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/store"
	"lab-monitor/internal/server/updates"
)

// stationAutoUpdate: the kiosk admin logged in at the station changed its
// automatic update. Only a user the server marked as kiosk admin, logged in
// right now on this connection; stored per station, like a change from the panel.
func (h *Hub) stationAutoUpdate(c *conn, mode string) (string, error) {
	c.mu.Lock()
	uid := c.userID
	c.mu.Unlock()
	code := ""
	err := h.st.WithTx(c.ctx, func(t *store.Tx) error {
		u, err := t.UserByID(uid)
		if uid == 0 || err != nil || !u.KioskAdmin {
			code = "forbidden"
			return nil
		}
		if err := t.SetStationAutoUpdate(c.stationID, mode); err != nil {
			return err
		}
		_, err = t.Audit(store.ActorStation, c.stationID, "updates.station_auto", "station:"+c.stationID,
			map[string]any{"mode": mode, "by_user": uid, "name": u.DisplayName, "at": "station"}, c.ip)
		return err
	})
	return code, err
}

// autoUpdate: when a station connects with an older version than the newest
// one downloaded to the server, it gets a signed UpdateAgent "at restart".
// The station applies it only right after it started with nobody logged in;
// otherwise at its next restart (it is offered again on every connection).
func (h *Hub) autoUpdate(c *conn, stationVersion string) {
	if h.Updates == nil {
		return
	}
	latest := h.Updates.Latest()
	if latest == "" {
		return
	}
	if cmp, ok := updates.CompareVersions(latest, stationVersion); !ok || cmp <= 0 {
		return
	}
	on := false
	pending := false
	h.st.WithTx(c.ctx, func(t *store.Tx) error {
		var err error
		if _, on, err = t.StationAutoUpdate(c.stationID); err != nil { // this station's own switch
			return err
		}
		cmds, err := t.PendingCommands(c.stationID)
		for _, x := range cmds {
			if x.Type == protocol.CmdUpdateAgent {
				pending = true
			}
		}
		return err
	})
	if !on || pending {
		return
	}
	m, err := h.Updates.Manifest(latest)
	if err != nil {
		return
	}
	h.Enqueue(c.ctx, c.stationID, protocol.CmdUpdateAgent,
		protocol.UpdateParams{Version: m.Version, Files: m.Files, AtRestart: true}, 10*time.Minute, "system:auto-update")
}
