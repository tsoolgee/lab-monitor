package httpapi

import (
	"path/filepath"
	"os"
	"io"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"lab-monitor/internal/pki"
	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/accounting"
	"lab-monitor/internal/server/hub"
	"lab-monitor/internal/server/passwd"
	"lab-monitor/internal/server/policy"
	"lab-monitor/internal/server/store"
)

func strconvI(n int64) string { return strconv.FormatInt(n, 10) }

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// AdminRoutes registers every admin endpoint under /api/v1/admin/.
func (a *Admin) AdminRoutes(mux *http.ServeMux) {
	p := "/api/v1/admin/"
	mux.HandleFunc("POST "+p+"login", a.login)
	mux.HandleFunc("POST "+p+"login/totp", a.loginTOTP)
	mux.HandleFunc("POST "+p+"logout", a.authed("", a.logout))
	mux.HandleFunc("GET "+p+"me", a.authed("", a.me))
	mux.HandleFunc("POST "+p+"me/password", a.authed("", a.changeOwnPassword))
	mux.HandleFunc("POST "+p+"me/2fa", a.authed("", a.setOwn2FA))

	mux.HandleFunc("GET "+p+"overview", a.authed(PermView, a.overview))
	mux.HandleFunc("GET "+p+"events", a.authed(PermView, a.liveEvents))

	mux.HandleFunc("GET "+p+"stations", a.authed(PermView, a.listStations))
	mux.HandleFunc("POST "+p+"stations", a.authed(PermStations, a.createStation))
	mux.HandleFunc("PUT "+p+"stations/{id}", a.authed(PermStations, a.updateStation))
	mux.HandleFunc("POST "+p+"stations/{id}/token", a.authed(PermStations, a.stationToken))
	mux.HandleFunc("POST "+p+"stations/{id}/revoke", a.authed(PermStations, a.revokeStation))
	mux.HandleFunc("POST "+p+"stations/{id}/quarantine", a.authed(PermPower, a.quarantineStation))
	mux.HandleFunc("GET "+p+"stations/{id}/history", a.authed(PermView, a.stationHistory))

	mux.HandleFunc("POST "+p+"commands", a.authed(PermCommands, a.sendCommands))
	mux.HandleFunc("GET "+p+"commands", a.authed(PermView, a.listCommands))
	mux.HandleFunc("GET "+p+"stations/{id}/chat", a.authed(PermView, a.stationChat))
	mux.HandleFunc("GET "+p+"logs/server", a.authed(PermSettings, a.serverLog))
	mux.HandleFunc("POST "+p+"stations/{id}/logs/{name}", a.authed(PermSettings, a.stationLog))
	mux.HandleFunc("GET "+p+"chat/threads", a.authed(PermView, func(w http.ResponseWriter, r *http.Request, s *Session) {
		a.tx(w, r, func(t *store.Tx) (any, error) { return t.ChatThreads(300) })
	}))
	mux.HandleFunc("GET "+p+"users/{id}/chat", a.authed(PermView, func(w http.ResponseWriter, r *http.Request, s *Session) {
		id, err := pathID(r)
		if err != nil {
			writeErrMapped(w, err)
			return
		}
		a.tx(w, r, func(t *store.Tx) (any, error) { return t.ListUserChat(id, 300) })
	}))
	mux.HandleFunc("POST "+p+"users/{id}/chat", a.authed(PermCommands, a.chatToUser))
	mux.HandleFunc("GET "+p+"stations/{id}/timeline", a.authed(PermView, a.stationTimeline))

	mux.HandleFunc("GET "+p+"users", a.authed(PermView, a.listUsers))
	mux.HandleFunc("POST "+p+"users", a.authed(PermUsers, a.createUser))
	mux.HandleFunc("PUT "+p+"users/{id}", a.authed(PermUsers, a.updateUser))
	mux.HandleFunc("DELETE "+p+"users/{id}", a.authed(PermUsers, a.deleteUser))
	mux.HandleFunc("POST "+p+"users/{id}/password", a.authed(PermUsers, a.setUserPassword))
	mux.HandleFunc("POST "+p+"users/{id}/ledger", a.authed(PermBalance, a.addLedger))
	mux.HandleFunc("GET "+p+"users/{id}/ledger", a.authed(PermView, a.userLedger))
	mux.HandleFunc("GET "+p+"sessions", a.authed(PermView, a.openSessions))
	mux.HandleFunc("POST "+p+"sessions/{id}/end", a.authed(PermCommands, a.endSession))
	mux.HandleFunc("GET "+p+"groups", a.authed(PermView, a.listGroups))
	mux.HandleFunc("POST "+p+"groups", a.authed(PermPolicy, a.createGroup))

	mux.HandleFunc("GET "+p+"policies", a.authed(PermView, a.listPolicies))
	mux.HandleFunc("POST "+p+"policies", a.authed(PermPolicy, a.createPolicy))
	mux.HandleFunc("PUT "+p+"policies/{id}", a.authed(PermPolicy, a.updatePolicy))
	mux.HandleFunc("POST "+p+"policies/{id}/rollback", a.authed(PermPolicy, a.rollbackPolicy))
	mux.HandleFunc("GET "+p+"assignments", a.authed(PermView, a.listAssignments))
	mux.HandleFunc("POST "+p+"assignments", a.authed(PermPolicy, a.assign))
	mux.HandleFunc("DELETE "+p+"assignments", a.authed(PermPolicy, a.unassign))
	mux.HandleFunc("GET "+p+"policy-preview", a.authed(PermView, a.previewPolicy))

	mux.HandleFunc("GET "+p+"settings", a.authed(PermView, a.getSettings))
	mux.HandleFunc("PUT "+p+"settings", a.authed(PermSettings, a.putSettings))

	mux.HandleFunc("GET "+p+"exit-password", a.authed(PermView, a.listExitPasswords))
	mux.HandleFunc("PUT "+p+"exit-password", a.authed(PermExitPassword, a.setExitPassword))
	mux.HandleFunc("DELETE "+p+"exit-password/{station}", a.authed(PermExitPassword, a.clearExitPassword))

	mux.HandleFunc("GET "+p+"alerts", a.authed(PermView, a.listAlerts))
	mux.HandleFunc("POST "+p+"alerts/{id}/ack", a.authed(PermCommands, a.ackAlert))
	mux.HandleFunc("GET "+p+"audit", a.authed(PermAudit, a.listAudit))
	mux.HandleFunc("GET "+p+"audit/verify", a.authed(PermAudit, a.verifyAudit))

	mux.HandleFunc("GET "+p+"admins", a.authed(PermAdmins, a.listAdmins))
	mux.HandleFunc("POST "+p+"admins", a.authed(PermAdmins, a.createAdmin))
	mux.HandleFunc("PUT "+p+"admins/{id}", a.authed(PermAdmins, a.updateAdmin))
	mux.HandleFunc("POST "+p+"admins/{id}/reset-2fa", a.authed(PermAdmins, a.reset2FA))
	mux.HandleFunc("GET "+p+"apps", a.authed(PermView, a.listApps))
	a.GroupRoutes(mux)
	a.PresetRoutes(mux)
	mux.HandleFunc("POST "+p+"apps", a.authed(PermPolicy, a.createApp))
	mux.HandleFunc("PUT "+p+"apps/{id}", a.authed(PermPolicy, a.updateApp))
	mux.HandleFunc("DELETE "+p+"apps/{id}", a.authed(PermPolicy, a.deleteApp))
	mux.HandleFunc("GET "+p+"users/{id}/apps", a.authed(PermView, a.userApps))
	mux.HandleFunc("PUT "+p+"users/{id}/apps", a.authed(PermUsers, a.setUserApps))
	a.InstallRoutes(mux)
	a.ServerRoutes(mux)
	a.AlertRoutes(mux)
	a.ReportRoutes(mux)
	a.SiteRoutes(mux)
	a.RemoteRoutes(mux)
	a.UpdateRoutes(mux)
	a.ProfileRoutes(mux)
	mux.HandleFunc("POST "+p+"browse", a.authed(PermSettings, a.browseStation))
}

// tx runs fn and maps known errors to HTTP codes; on success writes out.
func (a *Admin) tx(w http.ResponseWriter, r *http.Request, fn func(*store.Tx) (any, error)) {
	var out any
	err := a.St.WithTx(r.Context(), func(t *store.Tx) error {
		var err error
		out, err = fn(t)
		return err
	})
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	if out == nil {
		out = map[string]bool{"ok": true}
	}
	writeJSON(w, http.StatusOK, out)
}

type apiErr struct {
	status int
	code   string
}

func (e apiErr) Error() string { return e.code }

func bad(code string) error { return apiErr{http.StatusBadRequest, code} }

func writeErrMapped(w http.ResponseWriter, err error) {
	var ae apiErr
	switch {
	case errors.As(err, &ae):
		fail(w, ae.status, ae.code)
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, "not_found")
	case errors.Is(err, store.ErrConflict):
		fail(w, http.StatusConflict, "conflict")
	case errors.Is(err, store.ErrInsufficient):
		fail(w, http.StatusConflict, "insufficient_balance")
	case errors.Is(err, store.ErrBadDomain):
		fail(w, http.StatusBadRequest, "bad_domain")
	case errors.Is(err, store.ErrBadAppPath):
		fail(w, http.StatusBadRequest, "bad_app_path")
	case errors.Is(err, store.ErrBadNationalID):
		fail(w, http.StatusBadRequest, "bad_national_id")
	case errors.Is(err, store.ErrBadStationID):
		fail(w, http.StatusBadRequest, "bad_station_id")
	case errors.Is(err, store.ErrUnknownSetting), errors.Is(err, store.ErrBadRole):
		fail(w, http.StatusBadRequest, "bad_request")
	default:
		fail(w, http.StatusInternalServerError, "internal")
	}
}

func pathID(r *http.Request) (int64, error) {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return 0, bad("bad_id")
	}
	return n, nil
}

func (s *Session) aid() string { return strconvI(s.Admin.ID) }

func (s *Session) aidPtr() *int64 { v := s.Admin.ID; return &v }

func (s *Session) audit(t *store.Tx, action, target string, details any) error {
	_, err := t.Audit(store.ActorAdmin, s.aid(), action, target, details, s.IP)
	return err
}

// ---- own account ----

// setOwn2FA: an admin turns two-step login off (or back on) for their own
// account. The password is asked again; every change is in the audit log.
func (a *Admin) setOwn2FA(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		Enabled  bool   `json:"enabled"`
		Password string `json:"password"`
	}
	if !readJSON(w, r, 2<<10, &req) {
		return
	}
	if !a.loginLim.Allow("reauth:" + strconvI(s.Admin.ID)) {
		fail(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	if !passwd.Verify(req.Password, s.Admin.PasswordHash) {
		fail(w, http.StatusForbidden, "bad_credentials")
		return
	}
	if req.Enabled == !s.Admin.TOTPOff { // already so: don't touch a working authenticator
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.SetAdminTOTPOff(s.Admin.ID, !req.Enabled); err != nil {
			return nil, err
		}
		act := "admin.2fa_off"
		if req.Enabled {
			act = "admin.2fa_on"
		}
		return nil, s.audit(t, act, "admin:"+s.Admin.Username, nil)
	})
}

func (a *Admin) changeOwnPassword(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		Old string `json:"old"`
		New string `json:"new"`
	}
	if !readJSON(w, r, 2<<10, &req) {
		return
	}
	if !a.loginLim.Allow("reauth:" + strconvI(s.Admin.ID)) {
		fail(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	if !passwd.Verify(req.Old, s.Admin.PasswordHash) {
		fail(w, http.StatusForbidden, "bad_credentials")
		return
	}
	if utf8.RuneCountInString(req.New) < 10 {
		fail(w, http.StatusBadRequest, "password_too_short")
		return
	}
	h, err := passwd.Hash(req.New, passwd.Default)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal")
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.SetAdminPassword(s.Admin.ID, h); err != nil {
			return nil, err
		}
		if err := t.DeleteAdminSessions(s.Admin.ID); err != nil { // log out everywhere
			return nil, err
		}
		return nil, s.audit(t, "admin.password_changed", "admin:"+s.Admin.Username, nil)
	})
}

// ---- overview & live ----

type stationView struct {
	store.Station
	Connected bool `json:"connected"`
}

func (a *Admin) overview(w http.ResponseWriter, r *http.Request, s *Session) {
	conn := a.Hub.Connected()
	a.tx(w, r, func(t *store.Tx) (any, error) {
		sts, err := t.ListStations()
		if err != nil {
			return nil, err
		}
		views := make([]stationView, 0, len(sts))
		for _, st := range sts {
			views = append(views, stationView{st, conn[st.StationID]})
		}
		open, err := t.OpenSessions()
		if err != nil {
			return nil, err
		}
		alerts, err := t.RecentSecurityEvents(true, 50)
		if err != nil {
			return nil, err
		}
		return map[string]any{"stations": views, "sessions": open, "alerts": alerts, "server_time": t.Now(), "input_locks": a.Hub.InputLocks()}, nil
	})
}

// liveEvents streams hub events as Server-Sent Events.
func (a *Admin) liveEvents(w http.ResponseWriter, r *http.Request, s *Session) {
	fl, ok := w.(http.Flusher)
	if !ok {
		fail(w, http.StatusInternalServerError, "no_stream")
		return
	}
	ch, stop := a.Hub.Subscribe()
	defer stop()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	fl.Flush()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		case e := <-ch:
			b, _ := json.Marshal(e)
			fmt.Fprintf(w, "data: %s\n\n", b)
			fl.Flush()
		}
	}
}

// ---- stations ----

func (a *Admin) listStations(w http.ResponseWriter, r *http.Request, s *Session) {
	conn := a.Hub.Connected()
	a.tx(w, r, func(t *store.Tx) (any, error) {
		sts, err := t.ListStations()
		views := make([]stationView, 0, len(sts))
		for _, st := range sts {
			views = append(views, stationView{st, conn[st.StationID]})
		}
		return views, err
	})
}

type stationReq struct {
	StationID   string `json:"station_id"`
	DisplayName string `json:"display_name"`
	Group       string `json:"group"`
	ReservedIP  string `json:"reserved_ip"`
	Notes       string `json:"notes"`
}

func (a *Admin) createStation(w http.ResponseWriter, r *http.Request, s *Session) {
	var req stationReq
	if !readJSON(w, r, 4<<10, &req) {
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.CreateStation(req.StationID, req.DisplayName, req.Group); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "station.create", "station:"+req.StationID, req)
	})
}

func (a *Admin) updateStation(w http.ResponseWriter, r *http.Request, s *Session) {
	var req stationReq
	if !readJSON(w, r, 4<<10, &req) {
		return
	}
	id := r.PathValue("id")
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.UpdateStationInfo(id, req.DisplayName, req.Group, req.ReservedIP, clip(req.Notes, 2000)); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "station.update", "station:"+id, req)
	})
	a.Hub.RefreshPolicy(id) // group may have changed
}

func (a *Admin) stationToken(w http.ResponseWriter, r *http.Request, s *Session) {
	id := r.PathValue("id")
	if !store.ValidStationID(id) {
		fail(w, http.StatusBadRequest, "bad_station_id")
		return
	}
	tok, err := a.ID.NewEnrollmentToken(r.Context(), id, s.aidPtr(), s.IP)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "station_id": id, "expires_in_sec": 24 * 3600,
		"ca_fingerprint": pki.Fingerprint(a.ID.CA.DER)})
}

func (a *Admin) stationHistory(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.StationHistory(r.PathValue("id"), 200) })
}

func (a *Admin) revokeStation(w http.ResponseWriter, r *http.Request, s *Session) {
	if err := a.ID.Revoke(r.Context(), r.PathValue("id"), s.aid(), s.IP); err != nil {
		writeErrMapped(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *Admin) quarantineStation(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		On bool `json:"on"`
	}
	if !readJSON(w, r, 1<<10, &req) {
		return
	}
	id := r.PathValue("id")
	a.tx(w, r, func(t *store.Tx) (any, error) {
		st := store.StationOffline
		if req.On {
			st = store.StationQuarantined
		}
		if err := t.SetStationStatus(id, st); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "station.quarantine", "station:"+id, req)
	})
	if req.On {
		a.Hub.Enqueue(r.Context(), id, protocol.CmdLockStation, nil, 10*time.Minute, "admin:"+s.aid())
	}
}

// ---- commands ----

// powerCommands need PermPower on top of PermCommands.
var powerCommands = map[string]bool{protocol.CmdRebootHost: true, protocol.CmdShutdownHost: true,
	protocol.CmdUpdateAgent: true, protocol.CmdRevokeCredentials: true, protocol.CmdEnterMaintenance: true,
	protocol.CmdExitMaintenance: true, protocol.CmdCollectDiag: true}

// remoteCommands go through the remote-control flow (T-15), not this endpoint.
var remoteCommands = map[string]bool{protocol.CmdStartRemote: true, protocol.CmdStopRemote: true}

// default TTLs: safety-critical commands expire fast (FR-C7).
var commandTTL = map[string]time.Duration{protocol.CmdRebootHost: 2 * time.Minute, protocol.CmdShutdownHost: 2 * time.Minute}

type commandReq struct {
	StationIDs []string        `json:"station_ids"`
	Type       string          `json:"type"`
	Params     json.RawMessage `json:"params,omitempty"`
	TTLSec     int64           `json:"ttl_sec,omitempty"`
}

// stationTimeline: everything that happened on a station (?days=1..90, default 7).
func (a *Admin) stationTimeline(w http.ResponseWriter, r *http.Request, s *Session) {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 || days > 90 {
		days = 7
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		return t.StationTimeline(r.PathValue("id"), t.Now()-int64(days)*86400, 1000)
	})
}

// stationChat: the message thread with one station (admin messages + user replies).
func (a *Admin) stationChat(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.ListChat(r.PathValue("id"), 200) })
}

func (a *Admin) sendCommands(w http.ResponseWriter, r *http.Request, s *Session) {
	var req commandReq
	if !readJSON(w, r, 32<<10, &req) {
		return
	}
	if len(req.StationIDs) == 0 || len(req.StationIDs) > 500 {
		fail(w, http.StatusBadRequest, "bad_station_ids")
		return
	}
	if _, err := protocol.NewMsg(req.Type, "", nil); err != nil || remoteCommands[req.Type] || !knownCommand(req.Type) {
		fail(w, http.StatusBadRequest, "bad_command")
		return
	}
	if powerCommands[req.Type] && !s.can(PermPower) {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}
	if req.Type == protocol.CmdRunScript {
		var sp struct {
			Script     string `json:"script"`
			TimeoutSec int    `json:"timeout_sec"`
		}
		json.Unmarshal(req.Params, &sp)
		var on bool
		a.St.WithTx(r.Context(), func(t *store.Tx) error { var err error; on, err = t.Feature(store.FeatRemoteScripts); return err })
		switch {
		case !s.can(PermRunScript):
			fail(w, http.StatusForbidden, "forbidden")
			return
		case !on:
			fail(w, http.StatusForbidden, "scripts_disabled")
			return
		case strings.TrimSpace(sp.Script) == "" || len(sp.Script) > 20000:
			fail(w, http.StatusBadRequest, "bad_script")
			return
		}
	}
	ttl := 10 * time.Minute
	if d, ok := commandTTL[req.Type]; ok {
		ttl = d
	}
	if req.TTLSec > 0 && req.TTLSec <= 24*3600 {
		ttl = time.Duration(req.TTLSec) * time.Second
	}
	var params any
	if len(req.Params) > 0 {
		params = req.Params
	}
	type res struct {
		StationID string `json:"station_id"`
		CommandID string `json:"command_id,omitempty"`
		Error     string `json:"error,omitempty"`
	}
	out := []res{}
	for _, id := range req.StationIDs {
		cid, err := a.Hub.Enqueue(r.Context(), id, req.Type, params, ttl, "admin:"+s.aid())
		x := res{StationID: id, CommandID: cid}
		if err != nil {
			x.Error = "failed"
			if errors.Is(err, store.ErrNotFound) {
				x.Error = "not_found"
			}
		}
		// ForceLogoff also ends the session on the server: the server is the authority (FR-ACC1)
		if err == nil && req.Type == protocol.CmdForceLogoff {
			var ids []string
			a.St.WithTx(r.Context(), func(t *store.Tx) error {
				open, err := t.OpenSessionsForStation(id)
				for _, ss := range open {
					ids = append(ids, ss.SessionID)
				}
				return err
			})
			// outside the transaction: the store has one connection, nesting would deadlock
			for _, sid := range ids {
				a.Acct.End(r.Context(), sid, "", store.EndAdminForced, "admin:"+s.aid(), s.IP)
			}
		}
		out = append(out, x)
	}
	if req.Type == protocol.CmdLockInput { // the panel shows "locked until…" on the station
		var lp struct {
			Minutes     int  `json:"minutes"`
			WhileRemote bool `json:"while_remote"`
		}
		json.Unmarshal(req.Params, &lp)
		for _, x := range out {
			if x.Error == "" {
				a.Hub.NoteInputLock(x.StationID, lp.Minutes, lp.WhileRemote)
			}
		}
	}
	if req.Type == protocol.CmdSendMessage {
		var mp struct {
			Text string `json:"text"`
		}
		json.Unmarshal(req.Params, &mp)
		a.St.WithTx(r.Context(), func(t *store.Tx) error {
			for _, x := range out {
				if x.Error == "" {
					var uid int64 // the user at that station now: the line is in their history too
					if open, err := t.OpenSessionsForStation(x.StationID); err == nil && len(open) > 0 {
						uid = open[0].UserID
					}
					t.AddChatU(x.StationID, uid, true, s.Admin.ShownName(), mp.Text)
				}
			}
			return nil
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func knownCommand(t string) bool {
	for _, c := range []string{protocol.CmdLockStation, protocol.CmdUnlockStation, protocol.CmdForceLogoff,
		protocol.CmdRebootHost, protocol.CmdShutdownHost, protocol.CmdSyncPolicy, protocol.CmdUpdateAgent,
		protocol.CmdEnterMaintenance, protocol.CmdExitMaintenance, protocol.CmdStartRemote, protocol.CmdStopRemote,
		protocol.CmdScreenshot, protocol.CmdSendMessage, protocol.CmdCollectDiag, protocol.CmdRevokeCredentials, protocol.CmdRunScript, protocol.CmdLockInput} {
		if c == t {
			return true
		}
	}
	return false
}

func (a *Admin) listCommands(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) {
		cmds, err := t.RecentCommands(r.URL.Query().Get("station"), 200)
		if err != nil {
			return nil, err
		}
		// "admin:1" -> the admin's name; "system:rollout" -> plain words
		names := map[string]string{"system:rollout": "עדכון אוטומטי"}
		if as, err := t.ListAdmins(); err == nil {
			for _, ad := range as {
				names["admin:"+strconvI(ad.ID)] = ad.Username
			}
		}
		for i := range cmds {
			if n, ok := names[cmds[i].IssuedBy]; ok {
				cmds[i].IssuedBy = n
			}
		}
		return cmds, nil
	})
}

// ---- users & balances ----

type userView struct {
	ID            int64   `json:"id"`
	NationalID    string  `json:"national_id"`
	DisplayName   string  `json:"display_name"`
	RoleGroupID   *int64  `json:"role_group_id"`
	TimeSec       int64   `json:"time_sec"`
	CreditAgorot  int64   `json:"credit_agorot"`
	Active        bool    `json:"active"`
	ValidFrom     *int64  `json:"valid_from"`
	ValidUntil    *int64  `json:"valid_until"`
	MaxConcurrent int64   `json:"max_concurrent"`
	QuotaDaily    *int64  `json:"quota_daily_sec"`
	QuotaWeekly   *int64  `json:"quota_weekly_sec"`
	QuotaMonthly  *int64  `json:"quota_monthly_sec"`
	QuotaTotal    *int64  `json:"quota_total_sec"`
	LobbyMaxSec   *int64  `json:"lobby_max_sec"`
	MaxDebtAgorot *int64  `json:"max_debt_agorot"`
	HoursJSON     *string `json:"hours_json"`
	Locked        bool    `json:"locked"`
	KioskAdmin    bool    `json:"kiosk_admin"`
}

func view(u store.User, now int64) userView {
	return userView{ID: u.ID, NationalID: u.NationalID, DisplayName: u.DisplayName, RoleGroupID: u.RoleGroupID,
		TimeSec: u.RemainingTimeSec, CreditAgorot: u.CreditAgorot, Active: u.Active, ValidFrom: u.ValidFrom,
		ValidUntil: u.ValidUntil, MaxConcurrent: u.MaxConcurrent, QuotaDaily: u.QuotaDaily, QuotaWeekly: u.QuotaWeekly,
		QuotaMonthly: u.QuotaMonthly, QuotaTotal: u.QuotaTotal, LobbyMaxSec: u.LobbyMaxSec, MaxDebtAgorot: u.MaxDebtAgorot,
		HoursJSON: u.HoursJSON, Locked: u.LockedUntil != nil && *u.LockedUntil > now, KioskAdmin: u.KioskAdmin}
}

func (a *Admin) listUsers(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) {
		us, err := t.ListUsers()
		out := make([]userView, 0, len(us))
		for _, u := range us {
			out = append(out, view(u, t.Now())) // never the password hash
		}
		return out, err
	})
}

type userReq struct {
	NationalID    string  `json:"national_id"`
	Password      string  `json:"password"`
	DisplayName   string  `json:"display_name"`
	RoleGroupID   *int64  `json:"role_group_id"`
	Active        *bool   `json:"active"`
	ValidFrom     *int64  `json:"valid_from"`
	ValidUntil    *int64  `json:"valid_until"`
	MaxConcurrent int64   `json:"max_concurrent"`
	QuotaDaily    *int64  `json:"quota_daily_sec"`
	QuotaWeekly   *int64  `json:"quota_weekly_sec"`
	QuotaMonthly  *int64  `json:"quota_monthly_sec"`
	QuotaTotal    *int64  `json:"quota_total_sec"`
	LobbyMaxSec   *int64  `json:"lobby_max_sec"`   // nil = global setting, 0 = no limit
	MaxDebtAgorot *int64  `json:"max_debt_agorot"` // nil = group/general
	HoursJSON     *string `json:"hours_json"`      // nil/"" = group/general, "always", or JSON windows
	KioskAdmin    *bool   `json:"kiosk_admin"`     // nil = unchanged; needs the settings permission
}

func (u userReq) fields() store.UserFields {
	active := u.Active == nil || *u.Active
	return store.UserFields{DisplayName: clip(u.DisplayName, 100), RoleGroupID: u.RoleGroupID, Active: active,
		ValidFrom: u.ValidFrom, ValidUntil: u.ValidUntil, MaxConcurrent: u.MaxConcurrent, QuotaDaily: u.QuotaDaily,
		QuotaWeekly: u.QuotaWeekly, QuotaMonthly: u.QuotaMonthly, QuotaTotal: u.QuotaTotal, LobbyMaxSec: u.LobbyMaxSec,
		MaxDebtAgorot: u.MaxDebtAgorot, HoursJSON: hoursOrNil(u.HoursJSON)}
}

func (a *Admin) createUser(w http.ResponseWriter, r *http.Request, s *Session) {
	var req userReq
	if !readJSON(w, r, 8<<10, &req) {
		return
	}
	if utf8.RuneCountInString(req.Password) < 4 {
		fail(w, http.StatusBadRequest, "password_too_short")
		return
	}
	h, err := passwd.Hash(req.Password, passwd.Default)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal")
		return
	}
	if _, err := checkHours(req.HoursJSON); err != nil {
		fail(w, http.StatusBadRequest, "bad_hours")
		return
	}
	if req.KioskAdmin != nil && *req.KioskAdmin && !s.can(PermSettings) {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		id, err := t.CreateUser(req.NationalID, h, req.fields())
		if err != nil {
			return nil, err
		}
		if req.KioskAdmin != nil && *req.KioskAdmin {
			if err := t.SetUserKioskAdmin(id, true); err != nil {
				return nil, err
			}
			if err := s.audit(t, "user.kiosk_admin", "user:"+strconvI(id), map[string]bool{"on": true}); err != nil {
				return nil, err
			}
		}
		return map[string]int64{"id": id}, s.audit(t, "user.create", "user:"+strconvI(id), map[string]string{"name": req.DisplayName})
	})
}

func (a *Admin) updateUser(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	var req userReq
	if !readJSON(w, r, 8<<10, &req) {
		return
	}
	if _, err := checkHours(req.HoursJSON); err != nil {
		fail(w, http.StatusBadRequest, "bad_hours")
		return
	}
	if req.KioskAdmin != nil && !s.can(PermSettings) {
		req.KioskAdmin = nil // without the settings permission the flag stays as it is
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.UpdateUser(id, req.fields()); err != nil {
			return nil, err
		}
		if req.KioskAdmin != nil {
			u, err := t.UserByID(id)
			if err != nil {
				return nil, err
			}
			if u.KioskAdmin != *req.KioskAdmin {
				if err := t.SetUserKioskAdmin(id, *req.KioskAdmin); err != nil {
					return nil, err
				}
				if err := s.audit(t, "user.kiosk_admin", "user:"+strconvI(id), map[string]bool{"on": *req.KioskAdmin}); err != nil {
					return nil, err
				}
			}
		}
		return nil, s.audit(t, "user.update", "user:"+strconvI(id), req.fields())
	})
	a.Hub.RefreshPolicy("") // the group (its programs and sites) may have changed
}

func (a *Admin) setUserPassword(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, 2<<10, &req) {
		return
	}
	if utf8.RuneCountInString(req.Password) < 4 {
		fail(w, http.StatusBadRequest, "password_too_short")
		return
	}
	h, err := passwd.Hash(req.Password, passwd.Default)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal")
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.SetPasswordHash(id, h); err != nil {
			return nil, err
		}
		if err := t.ResetLoginFailures(id); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "user.password_set", "user:"+strconvI(id), nil)
	})
}

type ledgerReq struct {
	DeltaTimeSec int64  `json:"delta_time_sec"`
	DeltaAgorot  int64  `json:"delta_agorot"`
	Reason       string `json:"reason"`
	Note         string `json:"note"`
	IdemKey      string `json:"idem_key"` // required: a retried click never charges twice (FR-A1)
}

func (a *Admin) addLedger(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	var req ledgerReq
	if !readJSON(w, r, 4<<10, &req) {
		return
	}
	if req.IdemKey == "" || len(req.IdemKey) > 100 {
		fail(w, http.StatusBadRequest, "idem_key_required")
		return
	}
	if req.Reason != store.ReasonTopup && req.Reason != store.ReasonRefund && req.Reason != store.ReasonAdjust {
		fail(w, http.StatusBadRequest, "bad_reason")
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		res, err := t.ApplyLedger(store.LedgerEntry{UserID: id, DeltaTime: req.DeltaTimeSec, DeltaAgorot: req.DeltaAgorot,
			Reason: req.Reason, AdminID: s.aidPtr(), Note: clip(req.Note, 500), IdemKey: "admin:" + req.IdemKey})
		if err != nil {
			return nil, err
		}
		if !res.Duplicate {
			if err := s.audit(t, "ledger."+req.Reason, "user:"+strconvI(id), req); err != nil {
				return nil, err
			}
		}
		return res, nil
	})
}

func (a *Admin) userLedger(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		all, err := t.LedgerForUser(id, 2000)
		if err != nil {
			return nil, err
		}
		// the per-minute billing ticks are not shown: the sessions list has each
		// session's time and cost. Printing (usage with a note) stays.
		l := []store.LedgerEntry{}
		for _, e := range all {
			if e.Reason == store.ReasonUsage && (e.Note == "" || e.Note == "offline") {
				continue
			}
			l = append(l, e)
			if len(l) == 300 {
				break
			}
		}
		ss, err := t.RecentSessions(id, 100)
		return map[string]any{"ledger": l, "sessions": ss}, err
	})
}

func (a *Admin) openSessions(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.OpenSessions() })
}

func (a *Admin) endSession(w http.ResponseWriter, r *http.Request, s *Session) {
	sid := r.PathValue("id")
	var station string
	err := a.St.WithTx(r.Context(), func(t *store.Tx) error {
		ss, err := t.SessionByID(sid)
		station = ss.StationID
		return err
	})
	if err == nil {
		err = a.Acct.End(r.Context(), sid, "", store.EndAdminForced, "admin:"+s.aid(), s.IP)
	}
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	a.Hub.Enqueue(r.Context(), station, protocol.CmdForceLogoff, map[string]string{"session_id": sid}, 10*time.Minute, "admin:"+s.aid())
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *Admin) listGroups(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.ListRoleGroups() })
}

func (a *Admin) createGroup(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		Name          string `json:"name"`
		DefaultPolicy *int64 `json:"default_policy_id"`
	}
	if !readJSON(w, r, 2<<10, &req) {
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		id, err := t.CreateRoleGroup(clip(req.Name, 100), req.DefaultPolicy)
		if err != nil {
			return nil, err
		}
		return map[string]int64{"id": id}, s.audit(t, "group.create", "group:"+strconvI(id), req)
	})
}

// ---- policies ----

func (a *Admin) listPolicies(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.ListPolicies() })
}

type policyReq struct {
	Name string          `json:"name"`
	Body json.RawMessage `json:"body"`
}

func (a *Admin) createPolicy(w http.ResponseWriter, r *http.Request, s *Session) {
	var req policyReq
	if !readJSON(w, r, 256<<10, &req) {
		return
	}
	if _, err := policy.Parse(string(req.Body)); err != nil || req.Name == "" {
		fail(w, http.StatusBadRequest, "bad_policy")
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		id, err := t.CreatePolicy(clip(req.Name, 100), string(req.Body), s.aidPtr())
		if err != nil {
			return nil, err
		}
		return map[string]int64{"id": id}, s.audit(t, "policy.create", "policy:"+strconvI(id), map[string]string{"name": req.Name})
	})
}

func (a *Admin) updatePolicy(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	var req policyReq
	if !readJSON(w, r, 256<<10, &req) {
		return
	}
	if _, err := policy.Parse(string(req.Body)); err != nil {
		fail(w, http.StatusBadRequest, "bad_policy")
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		v, err := t.UpdatePolicy(id, string(req.Body), s.aidPtr())
		if err != nil {
			return nil, err
		}
		return map[string]int64{"version": v}, s.audit(t, "policy.update", "policy:"+strconvI(id), map[string]int64{"version": v})
	})
	a.Hub.RefreshPolicy("")
}

func (a *Admin) rollbackPolicy(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	var req struct {
		Version int64 `json:"version"`
	}
	if !readJSON(w, r, 1<<10, &req) {
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		body, err := t.PolicyVersionBody(id, req.Version)
		if err != nil {
			return nil, err
		}
		v, err := t.UpdatePolicy(id, body, s.aidPtr())
		if err != nil {
			return nil, err
		}
		return map[string]int64{"version": v}, s.audit(t, "policy.rollback", "policy:"+strconvI(id), map[string]int64{"to": req.Version, "new_version": v})
	})
	a.Hub.RefreshPolicy("")
}

type assignReq struct {
	TargetType string `json:"target_type"`
	TargetID   string `json:"target_id"`
	PolicyID   int64  `json:"policy_id"`
	Priority   int64  `json:"priority"`
}

func (a *Admin) assign(w http.ResponseWriter, r *http.Request, s *Session) {
	var req assignReq
	if !readJSON(w, r, 2<<10, &req) {
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if _, err := t.PolicyByID(req.PolicyID); err != nil {
			return nil, err
		}
		if err := t.Assign(req.TargetType, req.TargetID, req.PolicyID, req.Priority); err != nil {
			return nil, bad("bad_target")
		}
		return nil, s.audit(t, "policy.assign", req.TargetType+":"+req.TargetID, req)
	})
	a.Hub.RefreshPolicy("")
}

func (a *Admin) listAssignments(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.ListAssignments() })
}

func (a *Admin) unassign(w http.ResponseWriter, r *http.Request, s *Session) {
	var req assignReq
	if !readJSON(w, r, 2<<10, &req) {
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.Unassign(req.TargetType, req.TargetID, req.PolicyID); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "policy.unassign", req.TargetType+":"+req.TargetID, req)
	})
	a.Hub.RefreshPolicy("")
}

// previewPolicy shows the effective policy before it is applied (spec 4.5).
func (a *Admin) previewPolicy(w http.ResponseWriter, r *http.Request, s *Session) {
	uid, _ := strconv.ParseInt(r.URL.Query().Get("user"), 10, 64)
	a.tx(w, r, func(t *store.Tx) (any, error) {
		return policy.Compute(t, r.URL.Query().Get("station"), uid)
	})
}

// ---- settings & switches ----

func (a *Admin) getSettings(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) {
		f, err := t.Features()
		if err != nil {
			return nil, err
		}
		set := map[string]string{}
		for k := range store.DefaultSettings {
			if set[k], err = t.Setting(k); err != nil {
				return nil, err
			}
		}
		return map[string]any{"features": f, "settings": set}, nil
	})
}

func (a *Admin) putSettings(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		Features map[string]bool   `json:"features"`
		Settings map[string]string `json:"settings"`
	}
	if !readJSON(w, r, 16<<10, &req) {
		return
	}
	if v, ok := req.Settings[store.SetConcurrentPolicy]; ok && v != "reject" && v != "takeover" && v != "ask" {
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		for k, v := range req.Features {
			if err := t.SetFeature(k, v); err != nil {
				return nil, err
			}
		}
		for k, v := range req.Settings {
			if err := t.SetSetting(k, v); err != nil {
				return nil, bad("bad_setting:" + k) // the panel shows which field
			}
		}
		return nil, s.audit(t, "settings.update", "", req)
	})
	if _, ok := req.Settings[store.SetPanelPublicURL]; ok {
		a.St.WithTx(r.Context(), func(t *store.Tx) error { // what was really stored (the save may have failed)
			u, _ := t.Setting(store.SetPanelPublicURL)
			TrustTunnel.Store(u != "")
			return nil
		})
	}
	a.Hub.RefreshPolicy("") // features travel inside the policy
}

// ---- exit password ----

func (a *Admin) listExitPasswords(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) {
		eps, err := t.ListExitPasswords()
		type meta struct {
			Scope  string `json:"scope"`
			SetAt  int64  `json:"set_at"`
			SetBy  string `json:"set_by"`
			Source string `json:"source"`
		}
		out := []meta{}
		for _, e := range eps {
			out = append(out, meta{e.Scope, e.SetAt, e.SetBy, e.Source}) // never the hash
		}
		return out, err
	})
}

func (a *Admin) setExitPassword(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		Scope    string `json:"scope"` // "*" or a station id
		Password string `json:"password"`
	}
	if !readJSON(w, r, 2<<10, &req) {
		return
	}
	if req.Scope == "" {
		req.Scope = store.ExitScopeAll
	}
	err := a.Hub.SetExitPassword(r.Context(), req.Scope, req.Password, s.aid(), s.IP)
	if errors.Is(err, hub.ErrExitPasswordTooShort) {
		fail(w, http.StatusBadRequest, "password_too_short")
		return
	}
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *Admin) clearExitPassword(w http.ResponseWriter, r *http.Request, s *Session) {
	if err := a.Hub.ClearStationExitPassword(r.Context(), r.PathValue("station"), s.aid(), s.IP); err != nil {
		writeErrMapped(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- alerts & audit ----

func (a *Admin) listAlerts(w http.ResponseWriter, r *http.Request, s *Session) {
	q := r.URL.Query()
	from, _ := strconv.ParseInt(q.Get("from"), 10, 64) // a date/time range (unix seconds)
	to, _ := strconv.ParseInt(q.Get("to"), 10, 64)
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.SecurityEventsBetween(q.Get("all") == "", from, to, 1000) })
}

func (a *Admin) ackAlert(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.AckSecurityEvent(id); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "alert.ack", "alert:"+strconvI(id), nil)
	})
}

func (a *Admin) listAudit(w http.ResponseWriter, r *http.Request, s *Session) {
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.AuditPage(before, 200) })
}

func (a *Admin) verifyAudit(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) {
		n, err := t.VerifyAudit()
		var b *store.AuditBroken
		if errors.As(err, &b) {
			return map[string]any{"ok": false, "rows": n, "broken_at": b.ID, "reason": b.Reason}, nil
		}
		m, err2 := t.ReconcileBalances()
		if err == nil {
			err = err2
		}
		return map[string]any{"ok": true, "rows": n, "balance_mismatches": m}, err
	})
}

// ---- admins ----

func (a *Admin) listAdmins(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) {
		as, err := t.ListAdmins()
		type v struct {
			ID         int64  `json:"id"`
			Username   string `json:"username"`
			Role       string `json:"role"`
			AllowedIPs string `json:"allowed_ips"`
			TwoFA      bool   `json:"two_fa"`
			TwoFAOff   bool   `json:"two_fa_off"`
			Disabled   bool   `json:"disabled"`
			LastLogin  *int64 `json:"last_login"`
			Display    string `json:"display_name"`
		}
		out := []v{}
		for _, x := range as {
			out = append(out, v{x.ID, x.Username, x.Role, x.AllowedIPs, x.TOTPConfirmed, x.TOTPOff, x.Disabled, x.LastLogin, x.ShownName()})
		}
		return out, err
	})
}

func (a *Admin) createAdmin(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		Username   string `json:"username"`
		Password   string `json:"password"`
		Role       string `json:"role"`
		AllowedIPs string `json:"allowed_ips"`
	}
	if !readJSON(w, r, 4<<10, &req) {
		return
	}
	if utf8.RuneCountInString(req.Password) < 10 {
		fail(w, http.StatusBadRequest, "password_too_short")
		return
	}
	h, err := passwd.Hash(req.Password, passwd.Default)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal")
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		id, err := t.CreateAdmin(req.Username, h, req.Role, req.AllowedIPs)
		if err != nil {
			return nil, err
		}
		return map[string]int64{"id": id}, s.audit(t, "admin.create", "admin:"+req.Username, map[string]string{"role": req.Role})
	})
}

func (a *Admin) updateAdmin(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	var req struct {
		Role        string  `json:"role"`
		AllowedIPs  string  `json:"allowed_ips"`
		Disabled    bool    `json:"disabled"`
		DisplayName *string `json:"display_name"`
	}
	if !readJSON(w, r, 2<<10, &req) {
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.UpdateAdmin(id, req.Role, req.AllowedIPs, req.Disabled); err != nil {
			return nil, err
		}
		if req.DisplayName != nil {
			if err := t.SetAdminDisplayName(id, *req.DisplayName); err != nil {
				return nil, err
			}
		}
		if n, err := t.CountActiveSuperAdmins(); err != nil || n == 0 {
			if err == nil {
				err = apiErr{http.StatusConflict, "last_superadmin"}
			}
			return nil, err
		}
		if req.Disabled {
			if err := t.DeleteAdminSessions(id); err != nil {
				return nil, err
			}
		}
		return nil, s.audit(t, "admin.update", "admin:"+strconvI(id), req)
	})
}

func (a *Admin) reset2FA(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.SetAdminTOTPOff(id, false); err != nil { // also undoes "2FA off"
			return nil, err
		}
		if err := t.DeleteAdminSessions(id); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "admin.2fa_reset", "admin:"+strconvI(id), nil)
	})
}

var _ = accounting.Unlimited

// ---- app catalog ----

func (a *Admin) listApps(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.ListApps() })
}

func (a *Admin) createApp(w http.ResponseWriter, r *http.Request, s *Session) {
	var req store.CatalogApp
	if !readJSON(w, r, 4<<10, &req) {
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		id, err := t.CreateApp(req)
		if err != nil {
			return nil, err
		}
		return map[string]int64{"id": id}, s.audit(t, "app.create", "app:"+strconvI(id), req)
	})
	a.Hub.RefreshPolicy("")
}

func (a *Admin) updateApp(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	var req store.CatalogApp
	if !readJSON(w, r, 4<<10, &req) {
		return
	}
	req.ID = id
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.UpdateApp(req); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "app.update", "app:"+strconvI(id), req)
	})
	a.Hub.RefreshPolicy("")
}

func (a *Admin) deleteApp(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.DeleteApp(id); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "app.delete", "app:"+strconvI(id), nil)
	})
	a.Hub.RefreshPolicy("")
}

func (a *Admin) userApps(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.UserAppIDs(id) })
}

func (a *Admin) setUserApps(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	var req struct {
		AppIDs []int64 `json:"app_ids"`
	}
	if !readJSON(w, r, 16<<10, &req) {
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.SetUserApps(id, req.AppIDs); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "user.apps", "user:"+strconvI(id), req.AppIDs)
	})
	a.Hub.RefreshPolicy("") // a station with this user logged in gets the new list now
}

// hoursOrNil: empty opening hours = inherit from the group / general (invalid ones are refused before).
func hoursOrNil(h *string) *string {
	v, err := checkHours(h)
	if err != nil {
		return nil
	}
	return v
}

// chatToUser answers a user: shown at the station they are logged in to now,
// and kept in their history (they see it in the personal area next time).
func (a *Admin) chatToUser(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	var req struct {
		Text string `json:"text"`
	}
	if !readJSON(w, r, 8<<10, &req) || strings.TrimSpace(req.Text) == "" {
		fail(w, http.StatusBadRequest, "bad_text")
		return
	}
	station := ""
	if err := a.St.WithTx(r.Context(), func(t *store.Tx) error {
		if _, err := t.UserByID(id); err != nil {
			return err
		}
		open, err := t.OpenSessionsForUser(id)
		if err != nil {
			return err
		}
		if len(open) > 0 {
			station = open[len(open)-1].StationID
		}
		if _, err := t.AddChatU(station, id, true, s.Admin.ShownName(), req.Text); err != nil {
			return err
		}
		return s.audit(t, "chat.to_user", "user:"+strconvI(id), map[string]string{"station": station})
	}); err != nil {
		writeErrMapped(w, err)
		return
	}
	delivered := false
	if station != "" { // on the screen now
		if _, err := a.Hub.Enqueue(r.Context(), station, protocol.CmdSendMessage, map[string]string{"text": req.Text}, 10*time.Minute, "admin:"+s.aid()); err == nil {
			delivered = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"station": station, "delivered": delivered})
}

// deleteUser ends the user's open sessions and removes them from the panel and
// from login (the history stays). Audited.
func (a *Admin) deleteUser(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	var open []string
	var name string
	if err := a.St.WithTx(r.Context(), func(t *store.Tx) error {
		u, err := t.UserByID(id)
		if err != nil {
			return err
		}
		name = u.DisplayName
		ss, err := t.OpenSessionsForUser(id)
		for _, x := range ss {
			open = append(open, x.SessionID)
		}
		return err
	}); err != nil {
		writeErrMapped(w, err)
		return
	}
	for _, sid := range open { // outside the transaction (one store connection)
		a.Acct.End(r.Context(), sid, "", store.EndAdminForced, "admin:"+s.aid(), s.IP)
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.DeleteUser(id); err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, s.audit(t, "user.delete", "user:"+strconvI(id), map[string]string{"name": name})
	})
	a.Hub.RefreshPolicy("")
}

// serverLog: the end of the server's own log (newest at the bottom).
func (a *Admin) serverLog(w http.ResponseWriter, r *http.Request, s *Session) {
	if a.DataDir == "" {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	text, err := tailText(filepath.Join(a.DataDir, "logs", "server.log"), 512<<10)
	if err != nil {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": "server", "text": text, "at": time.Now().Unix()})
}

// stationLog asks a connected station for the end of a log (signed GetLogs)
// and waits up to 15 seconds for it to arrive.
func (a *Admin) stationLog(w http.ResponseWriter, r *http.Request, s *Session) {
	id, name := r.PathValue("id"), r.PathValue("name")
	p := a.Hub.StationLogPath(id, name)
	if p == "" {
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	if !a.Hub.Connected()[id] {
		fail(w, http.StatusConflict, "station_offline")
		return
	}
	before := int64(0)
	if fi, err := os.Stat(p); err == nil {
		before = fi.ModTime().UnixNano()
	}
	if _, err := a.Hub.Enqueue(r.Context(), id, protocol.CmdGetLogs, map[string]string{"name": name}, time.Minute, "admin:"+s.aid()); err != nil {
		writeErrMapped(w, err)
		return
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(400 * time.Millisecond):
		}
		if fi, err := os.Stat(p); err == nil && fi.ModTime().UnixNano() > before {
			b, err := os.ReadFile(p)
			if err != nil {
				break
			}
			writeJSON(w, http.StatusOK, map[string]any{"name": name, "station": id, "text": string(b), "at": fi.ModTime().Unix()})
			return
		}
	}
	fail(w, http.StatusGatewayTimeout, "station_timeout")
}

func tailText(path string, max int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	start := int64(0)
	if fi.Size() > max {
		start = fi.Size() - max
	}
	f.Seek(start, 0)
	b, err := io.ReadAll(io.LimitReader(f, max))
	t := strings.ToValidUTF8(string(b), "")
	if start > 0 {
		if i := strings.IndexByte(t, '\n'); i >= 0 {
			t = t[i+1:]
		}
	}
	return t, err
}
