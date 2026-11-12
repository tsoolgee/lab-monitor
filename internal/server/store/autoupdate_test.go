package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

// A station's own automatic update switch: stored per station, overrides the
// switch for all stations, back to "like all" with "", and a v10 database gets the column.
func TestStationAutoUpdate(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kiosk.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	st.WithTx(ctx, func(x *Tx) error {
		for _, id := range []string{"PC-01", "PC-02"} {
			if err := x.CreateStation(id, id, ""); err != nil {
				t.Fatal(err)
			}
		}
		return nil
	})
	st.Close()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`ALTER TABLE stations DROP COLUMN auto_update`, `PRAGMA user_version = 10`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	db.Close()
	if st, err = Open(path); err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	err = st.WithTx(ctx, func(x *Tx) error {
		if _, on, _ := x.StationAutoUpdate("PC-01"); !on {
			t.Fatal("default: like all stations (on)")
		}
		if err := x.SetStationAutoUpdate("PC-01", AutoUpdateOff); err != nil {
			return err
		}
		if err := x.SetStationAutoUpdate("PC-01", "maybe"); err == nil {
			t.Fatal("bad mode accepted")
		}
		if err := x.SetStationAutoUpdate("NOPE", AutoUpdateOn); err == nil {
			t.Fatal("unknown station accepted")
		}
		if m, on, _ := x.StationAutoUpdate("PC-01"); m != "off" || on {
			t.Fatalf("PC-01: %q %v", m, on)
		}
		// all stations off: PC-02 follows, a station set "on" still updates
		if err := x.SetFeature(FeatAutoUpdate, false); err != nil {
			return err
		}
		if err := x.SetStationAutoUpdate("PC-01", AutoUpdateOn); err != nil {
			return err
		}
		if _, on, _ := x.StationAutoUpdate("PC-02"); on {
			t.Fatal("PC-02 must follow all stations (off)")
		}
		if _, on, _ := x.StationAutoUpdate("PC-01"); !on {
			t.Fatal("PC-01 set on")
		}
		modes, _ := x.StationAutoUpdateModes()
		if len(modes) != 1 || modes["PC-01"] != "on" {
			t.Fatalf("modes %v", modes)
		}
		if err := x.SetStationAutoUpdate("PC-01", AutoUpdateInherit); err != nil {
			return err
		}
		if _, on, _ := x.StationAutoUpdate("PC-01"); on {
			t.Fatal("back to like all stations (off)")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
