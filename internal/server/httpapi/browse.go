package httpapi

import (
	"encoding/json"
	"net/http"
	"time"

	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/store"
)

// browseStation: the folder picker of the file browser settings. The server
// sends a signed ListDir command to an online station and waits (up to 12
// seconds) for the names in that folder. Settings permission; audited like
// every command.
func (a *Admin) browseStation(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		StationID string `json:"station_id"`
		Path      string `json:"path"`
	}
	if !readJSON(w, r, 2<<10, &req) || req.StationID == "" || len(req.Path) > 400 {
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	if !a.Hub.Connected()[req.StationID] {
		fail(w, http.StatusConflict, "station_offline")
		return
	}
	id, err := a.Hub.Enqueue(r.Context(), req.StationID, protocol.CmdListDir, map[string]string{"path": req.Path}, 30*time.Second, "admin:"+s.aid())
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(300 * time.Millisecond):
		}
		var c store.CommandRow
		if err := a.St.WithTx(r.Context(), func(t *store.Tx) error { var err error; c, err = t.CommandByID(id); return err }); err != nil {
			continue
		}
		switch c.Status {
		case store.CmdSuccess:
			if !json.Valid([]byte(c.Result)) {
				fail(w, http.StatusBadGateway, "bad_result")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(c.Result))
			return
		case store.CmdFailed, store.CmdExpired:
			fail(w, http.StatusBadGateway, "station_failed") // an older station without ListDir answers "not implemented"
			return
		}
	}
	fail(w, http.StatusGatewayTimeout, "station_timeout")
}
