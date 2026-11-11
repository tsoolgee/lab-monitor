package httpapi

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/store"
)

// GroupRoutes: user groups with their own limits, programs and sites; programs
// for many users at once, and temporary grants.
func (a *Admin) GroupRoutes(mux *http.ServeMux) {
	p := "/api/v1/admin/"
	mux.HandleFunc("PUT "+p+"groups/{id}", a.authed(PermPolicy, a.updateGroup))
	mux.HandleFunc("DELETE "+p+"groups/{id}", a.authed(PermPolicy, a.deleteGroup))
	mux.HandleFunc("GET "+p+"groups/{id}/apps", a.authed(PermView, a.groupApps))
	mux.HandleFunc("PUT "+p+"groups/{id}/apps", a.authed(PermPolicy, a.setGroupApps))
	mux.HandleFunc("GET "+p+"groups/{id}/sites", a.authed(PermView, a.groupSites))
	mux.HandleFunc("PUT "+p+"groups/{id}/sites", a.authed(PermPolicy, a.setGroupSites))
	mux.HandleFunc("POST "+p+"users/grant-apps", a.authed(PermUsers, a.grantApps))
	mux.HandleFunc("GET "+p+"users/{id}/temp-apps", a.authed(PermView, a.userTempApps))
	mux.HandleFunc("DELETE "+p+"users/{id}/apps/{app}", a.authed(PermUsers, a.revokeUserApp))
}

var errBadHours = errors.New("bad_hours")

// checkHours validates opening hours as sent by the panel (nil / "" = inherit).
func checkHours(h *string) (*string, error) {
	if h == nil || *h == "" {
		return nil, nil
	}
	if _, _, err := protocol.ParseHours(*h); err != nil {
		return nil, errBadHours
	}
	return h, nil
}

type groupReq struct {
	Name          string  `json:"name"`
	QuotaDaily    *int64  `json:"quota_daily_sec"`
	QuotaWeekly   *int64  `json:"quota_weekly_sec"`
	QuotaMonthly  *int64  `json:"quota_monthly_sec"`
	QuotaTotal    *int64  `json:"quota_total_sec"`
	MaxDebtAgorot *int64  `json:"max_debt_agorot"`
	LobbyMaxSec   *int64  `json:"lobby_max_sec"`
	HoursJSON     *string `json:"hours_json"`
}

func (a *Admin) updateGroup(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	var req groupReq
	if !readJSON(w, r, 8<<10, &req) {
		return
	}
	hours, err := checkHours(req.HoursJSON)
	if err != nil || clip(req.Name, 100) == "" {
		fail(w, http.StatusBadRequest, "bad_group")
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		g := store.RoleGroup{ID: id, Name: clip(req.Name, 100), QuotaDaily: req.QuotaDaily, QuotaWeekly: req.QuotaWeekly,
			QuotaMonthly: req.QuotaMonthly, QuotaTotal: req.QuotaTotal, MaxDebtAgorot: req.MaxDebtAgorot,
			LobbyMaxSec: req.LobbyMaxSec, HoursJSON: hours}
		if err := t.UpdateRoleGroup(g); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "group.update", "group:"+strconvI(id), req)
	})
}

func (a *Admin) deleteGroup(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.DeleteRoleGroup(id); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "group.delete", "group:"+strconvI(id), nil)
	})
	a.Hub.RefreshPolicy("")
}

func (a *Admin) groupApps(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.GroupAppIDs(id) })
}

func (a *Admin) groupSites(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.GroupSiteIDs(id) })
}

func (a *Admin) setGroupApps(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	var req struct {
		AppIDs []int64 `json:"app_ids"`
	}
	if !readJSON(w, r, 32<<10, &req) {
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.SetGroupApps(id, req.AppIDs); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "group.apps", "group:"+strconvI(id), req)
	})
	a.Hub.RefreshPolicy("")
}

func (a *Admin) setGroupSites(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	var req struct {
		SiteIDs []int64 `json:"site_ids"`
	}
	if !readJSON(w, r, 32<<10, &req) {
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.SetGroupSites(id, req.SiteIDs); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "group.sites", "group:"+strconvI(id), req)
	})
	a.Hub.RefreshPolicy("")
}

// grantApps opens programs for many users at once, permanently (hours = 0) or for some hours.
func (a *Admin) grantApps(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		UserIDs []int64 `json:"user_ids"`
		AppIDs  []int64 `json:"app_ids"`
		Hours   float64 `json:"hours"` // 0 = permanent
	}
	if !readJSON(w, r, 64<<10, &req) {
		return
	}
	if len(req.UserIDs) == 0 || len(req.UserIDs) > 5000 || len(req.AppIDs) == 0 || req.Hours < 0 || req.Hours > 24*366 {
		fail(w, http.StatusBadRequest, "bad_request")
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		var exp *int64
		if req.Hours > 0 {
			v := t.Now() + int64(req.Hours*float64(time.Hour/time.Second))
			exp = &v
		}
		if err := t.GrantApps(req.UserIDs, req.AppIDs, exp); err != nil {
			return nil, err
		}
		return map[string]any{"expires_at": exp}, s.audit(t, "user.grant_apps", "users:"+strconv.Itoa(len(req.UserIDs)), req)
	})
	a.Hub.RefreshPolicy("")
}

func (a *Admin) userTempApps(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.UserTempApps(id) })
}

func (a *Admin) revokeUserApp(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	app, err := strconv.ParseInt(r.PathValue("app"), 10, 64)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_id")
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.RevokeUserApp(id, app); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "user.revoke_app", "user:"+strconvI(id), map[string]int64{"app": app})
	})
	a.Hub.RefreshPolicy("")
}
