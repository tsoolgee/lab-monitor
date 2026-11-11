package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

// A kiosk admin flag survives a reopen, and a v5 database gets the column.
func TestKioskAdminFlag(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "kiosk.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var uid int64
	st.WithTx(ctx, func(x *Tx) error {
		uid, _ = x.CreateUser("1", "h", UserFields{DisplayName: "דן", Active: true})
		return x.SetUserKioskAdmin(uid, true)
	})
	st.Close()

	// an older database: no column yet
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`ALTER TABLE users DROP COLUMN kiosk_admin`, `PRAGMA user_version = 5`} {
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
		u, err := x.UserByID(uid)
		if err != nil || u.KioskAdmin {
			t.Fatalf("after migration the flag starts off: %+v %v", u, err)
		}
		if err := x.SetUserKioskAdmin(uid, true); err != nil {
			t.Fatal(err)
		}
		if u, _ := x.UserByID(uid); !u.KioskAdmin {
			t.Fatal("flag not stored")
		}
		if err := x.SetUserKioskAdmin(9999, true); err != ErrNotFound {
			t.Fatalf("unknown user: %v", err)
		}
		return nil
	})
}
