package httpapi

import (
	"encoding/json"

	"lab-monitor/internal/server/passwd"
	"net/http"
	"strings"
	"unicode/utf8"

	"lab-monitor/internal/server/store"
)

// Admin profiles: every admin fills in their own details and chooses, for each
// one, from which permission level other admins may see it. The "team" page
// shows each admin what their own level allows; the owner always sees all.

// ProfileFields are the details a profile may hold (key -> label for the panel).
var ProfileFields = []string{"full_name", "phone", "email", "job", "notes"}

// Visibility levels, lowest first: who may see a detail.
var visRank = map[string]int{store.RoleReadOnly: 1, store.RoleSupport: 2, store.RoleOperator: 3, store.RoleSuperAdmin: 4, "self": 99}

type profileField struct {
	Value string `json:"v"`
	See   string `json:"see"` // ReadOnly (all admins) | Support | Operator | SuperAdmin | self
}

func parseProfile(raw string) map[string]profileField {
	m := map[string]profileField{}
	json.Unmarshal([]byte(raw), &m)
	return m
}

// visibleTo: may an admin with this role see a detail with this visibility.
func visibleTo(see, viewerRole string) bool {
	need, ok := visRank[see]
	if !ok {
		need = visRank[store.RoleSuperAdmin] // unknown: the safe side
	}
	return visRank[viewerRole] >= need
}

func (a *Admin) ProfileRoutes(mux *http.ServeMux) {
	p := "/api/v1/admin/"
	mux.HandleFunc("GET "+p+"me/profile", a.authed("", a.myProfile))
	mux.HandleFunc("PUT "+p+"me/profile", a.authed("", a.saveMyProfile))
	mux.HandleFunc("GET "+p+"team", a.authed(PermView, a.team))
	mux.HandleFunc("POST "+p+"admins/{id}/2fa-off", a.authed(PermAdmins, a.setOther2FA))
	mux.HandleFunc("POST "+p+"admins/{id}/password", a.authed(PermAdmins, a.setOtherPassword))
}

func (a *Admin) myProfile(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) {
		ad, err := t.AdminByID(s.Admin.ID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"username": ad.Username, "display_name": ad.DisplayName, "shown_name": ad.ShownName(), "role": ad.Role,
			"fields": parseProfile(ad.ProfileJSON)}, nil
	})
}

func (a *Admin) saveMyProfile(w http.ResponseWriter, r *http.Request, s *Session) {
	var req struct {
		DisplayName string                  `json:"display_name"`
		Fields      map[string]profileField `json:"fields"`
	}
	if !readJSON(w, r, 16<<10, &req) {
		return
	}
	clean := map[string]profileField{}
	for _, k := range ProfileFields {
		f, ok := req.Fields[k]
		if !ok {
			continue
		}
		f.Value = strings.TrimSpace(f.Value)
		if utf8.RuneCountInString(f.Value) > 300 {
			fail(w, http.StatusBadRequest, "too_long")
			return
		}
		if _, ok := visRank[f.See]; !ok {
			f.See = store.RoleReadOnly
		}
		if f.Value != "" {
			clean[k] = f
		}
	}
	b, _ := json.Marshal(clean)
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.SetAdminProfile(s.Admin.ID, string(b)); err != nil {
			return nil, err
		}
		if err := t.SetAdminDisplayName(s.Admin.ID, req.DisplayName); err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, s.audit(t, "admin.profile", "admin:"+strconvI(s.Admin.ID), nil)
	})
}

// team: every admin with the details the viewer's level may see.
func (a *Admin) team(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) {
		as, err := t.ListAdmins()
		if err != nil {
			return nil, err
		}
		type member struct {
			ID          int64             `json:"id"`
			Username    string            `json:"username"`
			DisplayName string            `json:"display_name"`
			Role        string            `json:"role"`
			Disabled    bool              `json:"disabled"`
			LastLogin   *int64            `json:"last_login"`
			Me          bool              `json:"me"`
			Fields      map[string]string `json:"fields"`
		}
		out := []member{}
		for _, ad := range as {
			m := member{ID: ad.ID, Username: ad.Username, DisplayName: ad.ShownName(), Role: ad.Role, Disabled: ad.Disabled,
				LastLogin: ad.LastLogin, Me: ad.ID == s.Admin.ID, Fields: map[string]string{}}
			for k, f := range parseProfile(ad.ProfileJSON) {
				if m.Me || visibleTo(f.See, s.Admin.Role) {
					m.Fields[k] = f.Value
				}
			}
			out = append(out, m)
		}
		return out, nil
	})
}

// setOther2FA: a SuperAdmin turns two-step login off (or back on) for another admin.
func (a *Admin) setOther2FA(w http.ResponseWriter, r *http.Request, s *Session) {
	if s.Admin.Role != store.RoleSuperAdmin {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	var req struct {
		Off bool `json:"off"`
	}
	if !readJSON(w, r, 1<<10, &req) {
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.SetAdminTOTPOff(id, req.Off); err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, s.audit(t, "admin.2fa_other", "admin:"+strconvI(id), map[string]bool{"off": req.Off})
	})
}

// setOtherPassword: a SuperAdmin sets a new password for another admin (the
// old one is never shown: only its hash is kept). That admin's open logins end.
func (a *Admin) setOtherPassword(w http.ResponseWriter, r *http.Request, s *Session) {
	if s.Admin.Role != store.RoleSuperAdmin {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}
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
		if err := t.SetAdminPassword(id, h); err != nil {
			return nil, err
		}
		if id != s.Admin.ID {
			if err := t.DeleteAdminSessions(id); err != nil {
				return nil, err
			}
		}
		return map[string]bool{"ok": true}, s.audit(t, "admin.password_by_super", "admin:"+strconvI(id), nil)
	})
}
