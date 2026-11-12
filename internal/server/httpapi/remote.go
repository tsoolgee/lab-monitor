package httpapi

import (
	"encoding/base64"
	"crypto/rand"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"net/url"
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
	// the same session over plain HTTP: some filters and proxies (NetFree, some
	// tunnels) do not pass WebSockets, and the viewer falls back to these
	mux.HandleFunc("GET "+p+"remote/{id}/frame", a.authed(PermRemoteView, a.remoteFrameHTTP))
	mux.HandleFunc("POST "+p+"remote/{id}/input", a.authed(PermRemoteView, a.remoteInputHTTP))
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
	if r.URL.Query().Get("enc") == "1" { // the panel decodes it (filters like NetFree replace real images)
		writeScrambled(w, b)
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
		Speed     string `json:"speed"`  // fast | normal | sharp
		Silent    bool   `json:"silent"` // the user is not shown that someone connected
		ShowName  bool   `json:"show_name"` // my display name next to the station's mouse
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
	o := hub.RemotePreset(req.Speed)
	o.Silent = req.Silent
	if req.ShowName && !req.Silent && req.Level == "control" {
		o.Label = s.Admin.ShownName()
	}
	rm, err := a.Hub.StartRemoteX(r.Context(), req.StationID, s.Admin.ID, req.Level, s.IP, o)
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
	}()
	go func() { // input from the browser
		defer cancel()
		for {
			_, b, err := ws.Read(ctx)
			if err != nil {
				return
			}
			rm.Seen()
			a.Hub.RemoteInput(rm, b)
		}
	}()
	idle := time.NewTimer(30 * time.Minute) // hard cap per session
	defer idle.Stop()
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	sentErr := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-rm.Done():
			return
		case <-idle.C:
			return
		case <-tick.C:
			rm.Seen()
			if e := rm.LastError(); e != sentErr { // why the screen stays empty
				sentErr = e
				b, _ := json.Marshal(map[string]string{"error": e})
				wctx, c := context.WithTimeout(ctx, 10*time.Second)
				err := ws.Write(wctx, websocket.MessageText, b)
				c()
				if err != nil {
					return
				}
			}
		case f := <-rm.Frames:
			rm.Seen()
			wctx, c := context.WithTimeout(ctx, 10*time.Second)
			err := ws.Write(wctx, websocket.MessageBinary, f)
			c()
			if err != nil {
				return
			}
		}
	}
}

// remoteFrameHTTP: the next frame after ?after=N (waits up to 8 seconds).
// 200 + image/jpeg with X-Frame-Seq, or 204 when nothing new came; the
// station's capture error is in X-Remote-Error.
func (a *Admin) remoteFrameHTTP(w http.ResponseWriter, r *http.Request, s *Session) {
	rm := a.ownRemote(r.PathValue("id"), s)
	if rm == nil {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	f, n, e := rm.Next(after, 8*time.Second)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Seq", strconv.FormatInt(n, 10))
	if e != "" {
		w.Header().Set("X-Remote-Error", url.QueryEscape(e))
	}
	if len(f) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Query().Get("fmt") == "json" { // the NetFree method: no image on the way
		writeScrambled(w, f)
		return
	}
	w.Header().Set("Content-Type", "image/jpeg") // the regular method
	w.Write(f)
}

// remoteInputHTTP: input events from a viewer without a WebSocket.
func (a *Admin) remoteInputHTTP(w http.ResponseWriter, r *http.Request, s *Session) {
	rm := a.ownRemote(r.PathValue("id"), s)
	if rm == nil {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	var evs []json.RawMessage
	if !readJSON(w, r, 64<<10, &evs) || len(evs) > 100 {
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	rm.Seen()
	for _, e := range evs {
		if err := a.Hub.RemoteInput(rm, e); err != nil {
			fail(w, http.StatusConflict, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// writeScrambled sends an image as plain data, XORed with a random byte: a
// filter on the way (NetFree replaces every image with "sent for inspection")
// sees no image, and the panel turns it back into one in the browser.
func writeScrambled(w http.ResponseWriter, b []byte) {
	var k [1]byte
	rand.Read(k[:])
	key := k[0] | 1
	out := make([]byte, len(b))
	for i, c := range b {
		out[i] = c ^ key
	}
	// as text inside JSON, like all the panel's data: NetFree blocks unknown
	// binary downloads (418) and swaps real images, but passes JSON
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"k": key, "d": base64.StdEncoding.EncodeToString(out)})
}
