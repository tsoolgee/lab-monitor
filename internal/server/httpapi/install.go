package httpapi

import (
	"net"
	"net/http"
	"strings"
	"time"

	"lab-monitor/internal/pki"
	"lab-monitor/internal/server/store"
)

// InstallConfig is kiosk-station.json: put it next to KioskStation-Setup.exe and
// the installer only asks for the station number and the local exit password.
type InstallConfig struct {
	Server        string   `json:"server"`         // host:port as the stations reach it
	CAFingerprint string   `json:"ca_fingerprint"` // the installer checks the server against it
	InstallKey    string   `json:"install_key"`
	StationPrefix string   `json:"station_prefix"` // station N -> <prefix><NN>, shown as "עמדה N"
	KioskUser     string   `json:"kiosk_user"`
	StaticIP      StaticIP `json:"static_ip"`
	ExpiresAt     int64    `json:"expires_at"`
	Debug         bool     `json:"debug,omitempty"` // test station on the server PC itself
}

// StaticIP: station N gets First + (N-1), in the same subnet the PC is in now
// (gateway, mask and DNS are kept from the current network settings).
type StaticIP struct {
	Enabled bool   `json:"enabled"`
	First   string `json:"first,omitempty"` // IPv4 of station 1
}

type installReq struct {
	Label         string `json:"label"`
	Server        string `json:"server"`
	Days          int64  `json:"days"`
	MaxUses       int64  `json:"max_uses"`
	StationPrefix string `json:"station_prefix"`
	StaticIP      bool   `json:"static_ip"`
	FirstIP       string `json:"first_ip"`
}

// InstallRoutes registers the install-key endpoints.
func (a *Admin) InstallRoutes(mux *http.ServeMux) {
	p := "/api/v1/admin/install-keys"
	mux.HandleFunc("GET "+p, a.authed(PermStations, a.listInstallKeys))
	mux.HandleFunc("POST "+p, a.authed(PermStations, a.createInstallConfig))
	mux.HandleFunc("POST "+p+"/{id}/revoke", a.authed(PermStations, a.revokeInstallKey))
}

func (a *Admin) createInstallConfig(w http.ResponseWriter, r *http.Request, s *Session) {
	var req installReq
	if !readJSON(w, r, 4<<10, &req) {
		return
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(req.Server))
	if err != nil || host == "" || port == "" {
		fail(w, http.StatusBadRequest, "bad_server")
		return
	}
	if req.Days <= 0 || req.Days > 90 {
		req.Days = 7
	}
	if req.MaxUses <= 0 || req.MaxUses > 1000 {
		req.MaxUses = 50
	}
	prefix := strings.TrimSpace(req.StationPrefix)
	if prefix == "" {
		prefix = "PC-"
	}
	if !store.ValidStationID(prefix + "01") {
		fail(w, http.StatusBadRequest, "bad_prefix")
		return
	}
	cfg := InstallConfig{Server: net.JoinHostPort(host, port), CAFingerprint: pki.Fingerprint(a.ID.CA.DER),
		StationPrefix: prefix, KioskUser: "kiosk"}
	if req.StaticIP {
		ip := net.ParseIP(strings.TrimSpace(req.FirstIP)).To4()
		if ip == nil || ip[3] == 0 || ip[3] == 255 {
			fail(w, http.StatusBadRequest, "bad_ip")
			return
		}
		cfg.StaticIP = StaticIP{Enabled: true, First: ip.String()}
	}
	key, err := a.ID.NewInstallKey(r.Context(), clip(req.Label, 60), time.Duration(req.Days)*24*time.Hour, req.MaxUses, s.aidPtr(), s.IP)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal")
		return
	}
	cfg.InstallKey = key
	cfg.ExpiresAt = time.Now().Add(time.Duration(req.Days) * 24 * time.Hour).Unix()
	w.Header().Set("Content-Disposition", `attachment; filename="kiosk-station.json"`)
	writeJSON(w, http.StatusOK, cfg)
}

func (a *Admin) listInstallKeys(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.ListInstallKeys() })
}

func (a *Admin) revokeInstallKey(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.RevokeInstallKey(id); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "install_key.revoke", "install_key:"+strconvI(id), nil)
	})
}
