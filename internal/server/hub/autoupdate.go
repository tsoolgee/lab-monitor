package hub

import (
	"time"

	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/store"
	"lab-monitor/internal/server/updates"
)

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
		if on, err = t.Feature(store.FeatAutoUpdate); err != nil {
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
