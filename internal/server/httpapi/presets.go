package httpapi

import (
	"net/http"

	"lab-monitor/internal/server/store"
)

// PresetRoutes: common programs, opened with one click.
func (a *Admin) PresetRoutes(mux *http.ServeMux) {
	p := "/api/v1/admin/apps/presets"
	mux.HandleFunc("GET "+p, a.authed(PermView, a.listPresets))
	mux.HandleFunc("POST "+p+"/{key}", a.authed(PermPolicy, a.addPreset))
}

type presetView struct {
	store.AppPreset
	Added string `json:"added"` // "" | for_all | per_user
}

func (a *Admin) listPresets(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) {
		added, err := t.PresetsAdded()
		if err != nil {
			return nil, err
		}
		out := []presetView{}
		for _, p := range store.AppPresets {
			out = append(out, presetView{p, added[p.Key]})
		}
		return out, nil
	})
}

func (a *Admin) addPreset(w http.ResponseWriter, r *http.Request, s *Session) {
	p, ok := store.PresetByKey(r.PathValue("key"))
	if !ok {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	var req struct {
		ForAll bool `json:"for_all"`
	}
	if !readJSON(w, r, 1<<10, &req) {
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		ids, err := t.AddPreset(p, req.ForAll)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ids": ids}, s.audit(t, "app.preset", "preset:"+p.Key, map[string]any{"for_all": req.ForAll, "ids": ids})
	})
	a.Hub.RefreshPolicy("")
}
