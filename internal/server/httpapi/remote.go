package httpapi

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"lab-monitor/internal/server/hub"
	"lab-monitor/internal/server/store"
)

// RemoteRoutes registers screenshots + remote control endpoints (T-15).
func (a *Admin) RemoteRoutes(mux *http.ServeMux) {
	p := "/api/v1/admin/"
	mux.HandleFunc("GET "+p+"screenshots", a.authed(PermView, a.listScreenshots))
	mux.HandleFunc("GET "+p+"screenshots/{id}/image", a.authed(PermView, a.screenshotImage))
	mux.HandleFunc("POST "+p+"remote", a.authed(PermRemoteView, a.startRemote))
	mux.HandleFunc("GET "+p+"remote/{id}/ws", a.authed(PermRemoteView, a.remoteWS))
	mux.HandleFunc("POST "+p+"remote/{id}/stop", a.authed(PermRemoteView, a.stopRemote))
}

func (a *Admin) listScreenshots(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.Screenshots(r.URL.Query().Get("station"), 100) })
}

func (a *Admin) screenshotImage(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_id")
		return
	}
	var shot store.Screenshot
	if err := a.St.WithTx(r.Context(), func(t *store.Tx) error {
		var err error
		shot, err = t.ScreenshotByID(id)
		return err
	}); err != nil {
		writeErrMapped(w, err)
		return
	}
	if a.Hub.DataDir == "" || strings.Contains(shot.File, "..") {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	b, err := os.ReadFile(filepath.Join(a.Hub.DataDir, shot.File))
	if err != nil {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.Write(b)
}

func (a *Admin) startRemote(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		StationID string `json:"station_id"`
		Level     string `json:"level"`
	}
	if !readJSON(w, r, 1<<10, &req) {
		return
	}
	if req.Level == "control" && !s.can(PermRemoteControl) {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}
	var on bool
	a.St.WithTx(r.Context(), func(t *store.Tx) error { var err error; on, err = t.Feature(store.FeatRemoteControl); return err })
	if !on {
		fail(w, http.StatusForbidden, "remote_disabled")
		return
	}
	rm, err := a.Hub.StartRemote(r.Context(), req.StationID, s.Admin.ID, req.Level, s.IP)
	if errors.Is(err, hub.ErrStationOffline) {
		fail(w, http.StatusConflict, "station_offline")
		return
	}
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"remote_id": rm.ID, "level": rm.Level})
}

func (a *Admin) ownRemote(id string, s *Session) *hub.Remote {
	rm := a.Hub.Remote(id)
	if rm == nil || rm.AdminID != s.Admin.ID {
		return nil
	}
	return rm
}

func (a *Admin) stopRemote(w http.ResponseWriter, r *http.Request, s *Session) {
	if rm := a.ownRemote(r.PathValue("id"), s); rm != nil {
		a.Hub.StopRemote(r.Context(), rm.ID, s.IP)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// remoteWS streams frames (binary) to the browser and relays input (text JSON).
// The browser's origin must be this server (default check of websocket.Accept).
func (a *Admin) remoteWS(w http.ResponseWriter, r *http.Request, s *Session) {
	rm := a.ownRemote(r.PathValue("id"), s)
	if rm == nil {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	ws.SetReadLimit(4 << 10)
	ctx, cancel := context.WithCancel(r.Context())
	defer func() {
		cancel()
		ws.Close(websocket.StatusNormalClosure, "")
		a.Hub.StopRemote(context.Background(), rm.ID, s.IP)
	}()
	go func() { // input from the browser
		defer cancel()
		for {
			_, b, err := ws.Read(ctx)
			if err != nil {
				return
			}
			a.Hub.RemoteInput(rm, b)
		}
	}()
	idle := time.NewTimer(30 * time.Minute) // hard cap per session
	defer idle.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-rm.Done():
			return
		case <-idle.C:
			return
		case f := <-rm.Frames:
			wctx, c := context.WithTimeout(ctx, 10*time.Second)
			err := ws.Write(wctx, websocket.MessageBinary, f)
			c()
			if err != nil {
				return
			}
		}
	}
}
