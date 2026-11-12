package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/identity"
	"lab-monitor/internal/server/store"
	"lab-monitor/internal/server/updates"
)

const secretGitHubToken = "github_token"

// UpdateFileHandler serves station files of a downloaded version over mTLS.
// Only enrolled, non-revoked stations may download; only manifest files are served.
func UpdateFileHandler(id *identity.Identity, us updates.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, err := id.Authenticate(r.Context(), r.TLS); err != nil {
			fail(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		p, err := us.FilePath(r.PathValue("ver"), r.PathValue("file"))
		if err != nil {
			fail(w, http.StatusNotFound, "not_found")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeFile(w, r, p)
	}
}

// UpdateRoutes registers the admin update endpoints.
func (a *Admin) UpdateRoutes(mux *http.ServeMux) {
	p := "/api/v1/admin/updates"
	mux.HandleFunc("GET "+p, a.authed(PermView, a.updatesInfo))
	mux.HandleFunc("PUT "+p+"/token", a.authed(PermSettings, a.setGitHubToken))
	mux.HandleFunc("POST "+p+"/check", a.authed(PermSettings, a.checkReleases))
	mux.HandleFunc("POST "+p+"/download", a.authed(PermSettings, a.downloadRelease))
	mux.HandleFunc("DELETE "+p+"/downloaded/{version}", a.authed(PermSettings, func(w http.ResponseWriter, r *http.Request, s *Session) {
		v := r.PathValue("version")
		if pr := updates.CurrentProgress(); pr.Running && pr.Version == v {
			fail(w, http.StatusConflict, "download_running")
			return
		}
		if err := a.Updates.Remove(v); err != nil {
			fail(w, http.StatusNotFound, "not_downloaded")
			return
		}
		a.St.WithTx(r.Context(), func(t *store.Tx) error { return s.audit(t, "updates.removed", "version:"+v, nil) })
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("GET "+p+"/progress", a.authed(PermView, func(w http.ResponseWriter, r *http.Request, s *Session) {
		writeJSON(w, http.StatusOK, updates.CurrentProgress())
	}))
	mux.HandleFunc("POST "+p+"/deploy", a.authed(PermPower, a.deployUpdate))
	mux.HandleFunc("PUT "+p+"/stations/{id}/auto", a.authed(PermSettings, a.setStationAutoUpdate))
	mux.HandleFunc("POST "+p+"/server", a.authed(PermSettings, a.updateServer))
}

func (a *Admin) ghClient(r *http.Request) (*updates.Client, error) {
	var tok string
	err := a.St.WithTx(r.Context(), func(t *store.Tx) error {
		var err error
		tok, _, err = t.Secret(secretGitHubToken)
		return err
	})
	return &updates.Client{Repo: updates.DefaultRepo, Token: tok, BaseURL: a.GitHubAPI}, err
}

func (a *Admin) updatesInfo(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) {
		tok, _, err := t.Secret(secretGitHubToken)
		if err != nil {
			return nil, err
		}
		sts, err := t.ListStations()
		type sv struct {
			StationID string `json:"station_id"`
			Version   string `json:"version"`
			Status    string `json:"status"`
			AutoMode  string `json:"auto_mode"` // the station's own switch: "" = like all | on | off
			Auto      bool   `json:"auto"`      // it updates automatically
		}
		auto, _ := t.Feature(store.FeatAutoUpdate)
		serverAuto, _ := t.Feature(store.FeatServerAutoUpdate)
		modes, _ := t.StationAutoUpdateModes()
		list := []sv{}
		for _, x := range sts {
			m := modes[x.StationID]
			list = append(list, sv{x.StationID, x.ServiceVersion, x.Status, m, store.EffectiveAutoUpdate(m, auto)})
		}
		stationLatest, _ := a.Updates.StationLatest()
		stationOf := map[string]string{} // release -> the station version inside it
		for _, v := range a.Updates.Versions() {
			if m, err := a.Updates.Manifest(v); err == nil {
				stationOf[v] = m.Version
			}
		}
		remote, checked := updates.RemoteLatest()
		ready := "" // a downloaded version newer than the running server, with its exe
		if v := a.Updates.Latest(); v != "" && a.Updates.ServerExe(v) != "" {
			if cmp, ok := updates.CompareVersions(v, a.ServerVersion); ok && cmp > 0 {
				ready = v
			}
		}
		newer := ""
		if cmp, ok := updates.CompareVersions(remote, a.ServerVersion); remote != "" && ok && cmp > 0 {
			newer = remote
		}
		return map[string]any{"server_version": a.ServerVersion, "token_set": tok != "",
			"downloaded": a.Updates.Versions(), "stations": list, "auto_update": auto, "server_auto_update": serverAuto,
			"remote_latest": remote, "remote_checked": checked, "remote_newer": newer, "server_ready": ready,
			"station_latest": stationLatest, "station_of": stationOf}, err
	})
}

func (a *Admin) setGitHubToken(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		Token string `json:"token"`
	}
	if !readJSON(w, r, 2<<10, &req) {
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.SetSecret(secretGitHubToken, strings.TrimSpace(req.Token)); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "updates.token_set", "", nil) // the token itself is never logged
	})
}

func (a *Admin) checkReleases(w http.ResponseWriter, r *http.Request, s *Session) {
	c, err := a.ghClient(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	rels, err := c.Releases(ctx)
	if err != nil {
		fail(w, http.StatusBadGateway, "github_error")
		return
	}
	writeJSON(w, http.StatusOK, rels)
}

func (a *Admin) downloadRelease(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		Version string `json:"version"`
		Install bool   `json:"install"` // then install it on the server (one button in the panel)
	}
	if !readJSON(w, r, 1<<10, &req) || !updates.ValidVersion(req.Version) {
		fail(w, http.StatusBadRequest, "bad_version")
		return
	}
	c, err := a.ghClient(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	if !updates.TryStart(req.Version) {
		fail(w, http.StatusConflict, "download_running")
		return
	}
	if req.Install {
		updates.SetInstall()
	}
	// in the background: a refresh or a closed panel does not stop it, and the
	// panel follows it with GET /updates/progress
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		m, err := a.Updates.Download(ctx, c, req.Version)
		exe := ""
		if err == nil && req.Install {
			if exe = a.Updates.ServerExe(req.Version); exe == "" || a.SelfUpdate == nil {
				err = errors.New("the release has no server file")
			}
		}
		if err == nil && exe != "" {
			updates.MarkInstalling() // the panel shows "installing" until the server is back
		} else {
			updates.Finish(err)
		}
		a.St.WithTx(context.Background(), func(t *store.Tx) error {
			if err != nil {
				return s.audit(t, "updates.download_failed", "version:"+req.Version, map[string]string{"error": err.Error()})
			}
			if exe != "" {
				s.audit(t, "updates.server", "version:"+req.Version, nil)
			}
			return s.audit(t, "updates.downloaded", "version:"+req.Version, m.Files)
		})
		if exe != "" {
			time.Sleep(2 * time.Second) // the panel sees "installing" first
			if err := a.SelfUpdate(exe); err != nil {
				updates.Finish(err)
				a.St.WithTx(context.Background(), func(t *store.Tx) error {
					_, e := t.Audit(store.ActorSystem, "", "updates.server_failed", "", map[string]string{"error": err.Error()}, "")
					return e
				})
			}
		}
	}()
	writeJSON(w, http.StatusAccepted, updates.CurrentProgress())
}

// setStationAutoUpdate: one station's own automatic update switch ("" = like
// all the stations). Also what a kiosk admin set at the station is changed here.
func (a *Admin) setStationAutoUpdate(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		Mode string `json:"mode"`
	}
	if !readJSON(w, r, 1<<10, &req) {
		return
	}
	if !store.ValidAutoUpdateMode(req.Mode) {
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	id := r.PathValue("id")
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.SetStationAutoUpdate(id, req.Mode); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "updates.station_auto", "station:"+id, map[string]string{"mode": req.Mode})
	})
	a.Hub.RefreshPolicy(id) // the station shows its switch to a kiosk admin (harmless if nothing changed)
}

func (a *Admin) deployUpdate(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		Version    string   `json:"version"`
		StationIDs []string `json:"station_ids"` // empty = all enrolled stations
		Now        bool     `json:"now"`         // false = at each station's next restart (nobody is disconnected)
	}
	if !readJSON(w, r, 32<<10, &req) {
		return
	}
	m, err := a.Updates.Manifest(req.Version)
	if err != nil {
		fail(w, http.StatusNotFound, "not_downloaded")
		return
	}
	ids := req.StationIDs
	if len(ids) == 0 {
		a.St.WithTx(r.Context(), func(t *store.Tx) error {
			sts, err := t.ListStations()
			for _, x := range sts {
				if !x.Revoked && x.Status != store.StationProvisioning {
					ids = append(ids, x.StationID)
				}
			}
			return err
		})
	}
	// the signed command carries every file's hash: the station verifies what it downloads
	params := protocol.UpdateParams{Version: m.Version, Files: m.Files, AtRestart: !req.Now}
	ttl := 10 * time.Minute
	if req.Now {
		ttl = 24 * time.Hour // offline stations get it when they come back
	}
	sent := 0
	for _, id := range ids {
		if _, err := a.Hub.Enqueue(r.Context(), id, protocol.CmdUpdateAgent, params, ttl, "admin:"+s.aid()); err == nil {
			sent++
		}
	}
	writeJSON(w, http.StatusOK, map[string]int{"sent": sent})
}

func (a *Admin) updateServer(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		Version string `json:"version"`
	}
	if !readJSON(w, r, 1<<10, &req) {
		return
	}
	exe := a.Updates.ServerExe(req.Version)
	if exe == "" || a.SelfUpdate == nil {
		fail(w, http.StatusNotFound, "not_downloaded")
		return
	}
	a.St.WithTx(r.Context(), func(t *store.Tx) error {
		return s.audit(t, "updates.server", "version:"+req.Version, nil)
	})
	writeJSON(w, http.StatusOK, map[string]bool{"restarting": true})
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	go func() {
		time.Sleep(time.Second)
		if err := a.SelfUpdate(exe); err != nil {
			a.St.WithTx(context.Background(), func(t *store.Tx) error {
				_, e := t.Audit(store.ActorSystem, "", "updates.server_failed", "", map[string]string{"error": err.Error()}, "")
				return e
			})
		}
	}()
}
