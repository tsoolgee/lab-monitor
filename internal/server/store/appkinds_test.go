package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

// A v2 database (path UNIQUE, no kind) is rebuilt: explorer becomes the desktop
// (system), the rest stay programs, ids and per-user grants survive.
func TestMigrateAppKinds(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kiosk.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var uid int64
	st.WithTx(ctx, func(x *Tx) error {
		uid, _ = x.CreateUser("1", "h", UserFields{DisplayName: "דן", Active: true})
		return nil
	})
	st.Close()

	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`DROP TABLE app_catalog`,
		`CREATE TABLE app_catalog (id INTEGER PRIMARY KEY, name TEXT NOT NULL, path TEXT UNIQUE NOT NULL, sha256 TEXT NOT NULL DEFAULT '', for_all INTEGER NOT NULL DEFAULT 0)`,
		`INSERT INTO app_catalog (id, name, path, for_all) VALUES (1, 'שולחן', 'C:\Windows\explorer.exe', 1), (2, 'Word', 'C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE', 0)`,
		`INSERT INTO user_apps (user_id, app_id) VALUES (1, 2)`,
		`PRAGMA user_version = 2`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	db.Close()

	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.WithTx(ctx, func(x *Tx) error {
		apps, _ := x.ListApps()
		kinds := map[int64]string{}
		for _, a := range apps {
			kinds[a.ID] = a.Kind
		}
		if kinds[1] != AppKindSystem || kinds[2] != AppKindApp {
			t.Fatalf("kinds after migration: %+v", apps)
		}
		if ids, _ := x.UserAppIDs(uid); len(ids) != 1 || ids[0] != 2 {
			t.Fatalf("user grant lost: %v", ids)
		}
		// the same exe as a program too (File Explorer), but not twice the same kind
		if _, err := x.CreateApp(CatalogApp{Name: "סייר", Path: `C:\Windows\explorer.exe`, Kind: AppKindApp}); err != nil {
			t.Fatalf("explorer as app: %v", err)
		}
		if _, err := x.CreateApp(CatalogApp{Name: "x", Path: `C:\Windows\explorer.exe`, Kind: AppKindSystem}); err != ErrConflict {
			t.Fatalf("duplicate system entry: %v", err)
		}
		// presets: added once, a second time only opens them to everyone
		p, _ := PresetByKey("word")
		if _, err := x.AddPreset(p, false); err != nil {
			t.Fatal(err)
		}
		if got, _ := x.PresetsAdded(); got["word"] != "per_user" || got["file_explorer"] != "per_user" || got["desktop"] != "for_all" {
			t.Fatalf("presets state: %v", got)
		}
		x.AddPreset(p, true)
		if got, _ := x.PresetsAdded(); got["word"] != "for_all" || got["chrome"] != "" {
			t.Fatalf("presets after for_all: %v", got)
		}
		return nil
	})
}

// The kosher file browser is open to everyone from the start, once: an admin
// who removes it doesn't get it back on the next start.
func TestSeedKosherExplorer(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "kiosk.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	count := func() (n int) {
		st.WithTx(ctx, func(x *Tx) error {
			apps, _ := x.AppsForUser(0)
			for _, a := range apps {
				if a.Name == "סייר הקבצים" && a.ForAll {
					n++
				}
			}
			return nil
		})
		return
	}
	st.WithTx(ctx, func(x *Tx) error { return x.SeedDefaults() })
	if count() != len(KosherExplorerPaths) {
		t.Fatalf("seeded %d", count())
	}
	st.WithTx(ctx, func(x *Tx) error {
		apps, _ := x.ListApps()
		for _, a := range apps {
			x.DeleteApp(a.ID)
		}
		return x.SeedDefaults()
	})
	if count() != 0 {
		t.Fatal("removed program came back")
	}
}
