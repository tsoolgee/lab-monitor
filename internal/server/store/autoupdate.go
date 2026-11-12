package store

import "fmt"

// Automatic update switches. Three levels, all kept here on the server:
//   - FeatServerAutoUpdate: the server installs a new version on itself
//   - FeatAutoUpdate: all the stations (and downloading new versions from GitHub)
//   - per station (stations.auto_update): "" = like all the stations, "on", "off"
//
// A change made at a station (by a kiosk admin) is stored here too, per
// station, so the panel always sees it and can set it back.

// Station auto-update modes.
const (
	AutoUpdateInherit = ""
	AutoUpdateOn      = "on"
	AutoUpdateOff     = "off"
)

// ValidAutoUpdateMode reports whether m is one of the modes above.
func ValidAutoUpdateMode(m string) bool {
	return m == AutoUpdateInherit || m == AutoUpdateOn || m == AutoUpdateOff
}

// EffectiveAutoUpdate: what a station's mode means given the switch for all stations.
func EffectiveAutoUpdate(mode string, all bool) bool {
	switch mode {
	case AutoUpdateOn:
		return true
	case AutoUpdateOff:
		return false
	}
	return all
}

// StationAutoUpdate returns the station's own mode and whether it updates automatically.
func (t *Tx) StationAutoUpdate(id string) (mode string, on bool, err error) {
	all, err := t.Feature(FeatAutoUpdate)
	if err != nil {
		return "", false, err
	}
	err = t.queryRow(`SELECT auto_update FROM stations WHERE station_id=?`, id).Scan(&mode)
	if err != nil {
		return "", all, nil // unknown station: like all the stations
	}
	return mode, EffectiveAutoUpdate(mode, all), nil
}

// StationAutoUpdateModes returns every station's own mode (stations without one are left out).
func (t *Tx) StationAutoUpdateModes() (map[string]string, error) {
	rows, err := t.query(`SELECT station_id, auto_update FROM stations WHERE auto_update<>''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, m string
		if err := rows.Scan(&id, &m); err != nil {
			return nil, err
		}
		out[id] = m
	}
	return out, rows.Err()
}

// SetStationAutoUpdate sets a station's own mode ("" = like all the stations).
func (t *Tx) SetStationAutoUpdate(id, mode string) error {
	if !ValidAutoUpdateMode(mode) {
		return fmt.Errorf("%w: auto update mode %q", ErrUnknownSetting, mode)
	}
	res, err := t.exec(`UPDATE stations SET auto_update=? WHERE station_id=?`, mode, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
