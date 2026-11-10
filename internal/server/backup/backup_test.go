package backup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lab-monitor/internal/server/store"
)

func TestBackupAndRestore(t *testing.T) {
	ctx := context.Background()
	data := t.TempDir()
	st, err := store.Open(filepath.Join(data, "kiosk.db"))
	if err != nil {
		t.Fatal(err)
	}
	st.WithTx(ctx, func(x *store.Tx) error {
		x.CreateStation("PC-01", "", "")
		x.NextStationPolicyVersion("PC-01")
		_, err := x.CreateUser("1", "h", store.UserFields{DisplayName: "לפני", Active: true})
		return err
	})
	path, err := Now(ctx, st, data)
	if err != nil {
		t.Fatal(err)
	}
	if l := List(filepath.Join(data, "backups")); len(l) != 1 || l[0].Size == 0 {
		t.Fatalf("list %+v", l)
	}
	// changes after the backup, then the "disk dies"
	st.WithTx(ctx, func(x *store.Tx) error {
		_, err := x.CreateUser("2", "h", store.UserFields{DisplayName: "אחרי", Active: true})
		return err
	})
	if err := Restore(data, path); err == nil {
		t.Fatal("restore must refuse while the server has the database open")
	}
	st.Close()
	if err := Restore(data, path); err != nil {
		t.Fatal(err)
	}
	st2, _ := store.Open(filepath.Join(data, "kiosk.db"))
	defer st2.Close()
	st2.WithTx(ctx, func(x *store.Tx) error {
		us, _ := x.ListUsers()
		if len(us) != 1 || us[0].DisplayName != "לפני" {
			t.Fatalf("restored users %+v", us)
		}
		if v, _ := x.NextStationPolicyVersion("PC-01"); v < 100000 {
			t.Fatalf("policy versions not raised: %d", v)
		}
		if n, err := x.VerifyAudit(); err != nil || n == 0 {
			t.Fatalf("audit after restore: %d %v", n, err)
		}
		return nil
	})
	if m, _ := filepath.Glob(filepath.Join(data, "kiosk.db.before-restore-*")); len(m) != 1 {
		t.Fatal("previous database not kept")
	}
}

func TestPrune(t *testing.T) {
	dir := t.TempDir()
	for i, age := range []time.Duration{0, 20 * 24 * time.Hour} {
		p := filepath.Join(dir, prefix+string(rune('a'+i))+suffix)
		os.WriteFile(p, []byte("x"), 0o600)
		os.Chtimes(p, time.Now().Add(-age), time.Now().Add(-age))
	}
	prune(dir, 14, time.Now())
	if l := List(dir); len(l) != 1 {
		t.Fatalf("prune: %+v", l)
	}
}

func TestDriveCopyEncrypted(t *testing.T) {
	ctx := context.Background()
	data, drive := t.TempDir(), t.TempDir()
	st, _ := store.Open(filepath.Join(data, "kiosk.db"))
	st.WithTx(ctx, func(x *store.Tx) error {
		x.CreateUser("1", "h", store.UserFields{DisplayName: "דן", Active: true})
		return x.SetSetting(store.SetBackupOffsiteDir, drive)
	})
	// no password: local backup still made, Drive copy refused (never unencrypted)
	if p, err := Now(ctx, st, data); err == nil || p == "" {
		t.Fatalf("expected local ok + drive error: %q %v", p, err)
	}
	if m, _ := filepath.Glob(filepath.Join(drive, "*")); len(m) != 0 {
		t.Fatal("unencrypted copy written to Drive")
	}
	st.WithTx(ctx, func(x *store.Tx) error { return x.SetSecret("backup_password", "סיסמה-לגיבוי") })
	time.Sleep(1100 * time.Millisecond) // file names have 1 s resolution
	if _, err := Now(ctx, st, data); err != nil {
		t.Fatal(err)
	}
	m, _ := filepath.Glob(filepath.Join(drive, "*.db.enc"))
	if len(m) != 1 || !IsEncrypted(m[0]) {
		t.Fatalf("drive copy: %v", m)
	}
	b, _ := os.ReadFile(m[0])
	if bytes.Contains(b, []byte("SQLite format")) {
		t.Fatal("not encrypted")
	}
	st.Close()
	if err := RestoreFile(data, m[0], "wrong-password"); err == nil {
		t.Fatal("wrong password accepted")
	}
	if err := RestoreFile(data, m[0], "סיסמה-לגיבוי"); err != nil {
		t.Fatal(err)
	}
	st2, _ := store.Open(filepath.Join(data, "kiosk.db"))
	defer st2.Close()
	st2.WithTx(ctx, func(x *store.Tx) error {
		if us, _ := x.ListUsers(); len(us) != 1 || us[0].DisplayName != "דן" {
			t.Fatalf("restored from Drive copy: %+v", us)
		}
		return nil
	})
}
