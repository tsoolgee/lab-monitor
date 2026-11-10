package importer

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"lab-monitor/internal/server/passwd"
	"lab-monitor/internal/server/policy"
	"lab-monitor/internal/server/store"
)

const sample = `{
 "users": {
  "12345678": {"name": "דני", "pw": "abc", "profile": "תלמידים"},
  "987654321": {"name": "רות", "pw": 4321},
  "x": {"name": "שגוי", "pw": "1"},
  "111": {"name": "בלי סיסמה", "pw": ""}
 },
 "profiles": {
  "בסיס": {"enforce_block": true, "apps": [{"kind": "path", "value": "c:\\program files\\word\\winword.exe", "app_name": "Word"}]},
  "תלמידים": {"enforce_block": false, "apps": []}
 }
}`

var fast = passwd.Params{MemoryKiB: 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

func TestImport(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	rep, err := Import(ctx, st, strings.NewReader(sample), fast, true)
	if err != nil || rep.UsersCreated != 2 || rep.Profiles != 2 || len(rep.Skipped) != 2 {
		t.Fatalf("dry run: %+v %v", rep, err)
	}
	st.WithTx(ctx, func(x *store.Tx) error {
		if us, _ := x.ListUsers(); len(us) != 0 {
			t.Fatal("dry run wrote users")
		}
		return nil
	})

	rep, err = Import(ctx, st, strings.NewReader(sample), fast, false)
	if err != nil || rep.UsersCreated != 2 {
		t.Fatalf("import: %+v %v", rep, err)
	}
	st.WithTx(ctx, func(x *store.Tx) error {
		dani, err := x.UserByNationalID("012345678")
		if err != nil || dani.DisplayName != "דני" || !passwd.Verify("abc", dani.PasswordHash) || strings.Contains(dani.PasswordHash, "abc") {
			t.Fatalf("dani %+v %v", dani, err)
		}
		ruth, _ := x.UserByNationalID("987654321")
		if !passwd.Verify("4321", ruth.PasswordHash) {
			t.Fatal("numeric password")
		}
		x.CreateStation("LAB-01", "", "")
		// ruth had no profile -> base profile (Word allowed, enforce on)
		e, err := policy.Compute(x, "LAB-01", ruth.ID)
		if err != nil || len(e.Apps.Apps) != 1 || !e.Apps.EnforceBlock {
			t.Fatalf("ruth policy %+v %v", e, err)
		}
		e, _ = policy.Compute(x, "LAB-01", dani.ID)
		if e.Apps.EnforceBlock {
			t.Fatal("dani's profile is audit-only")
		}
		return nil
	})
	// running again changes nothing
	rep, err = Import(ctx, st, strings.NewReader(sample), fast, false)
	if err != nil || rep.UsersCreated != 0 || rep.UsersExisting != 2 {
		t.Fatalf("second import: %+v %v", rep, err)
	}
}
