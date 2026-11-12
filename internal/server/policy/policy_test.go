package policy

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"lab-monitor/internal/pki"
	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/store"
)

func TestMergeOrder(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	var uid int64
	err = st.WithTx(ctx, func(x *store.Tx) error {
		x.CreateStation("LAB-01", "", "room-a")
		g, _ := x.CreatePolicy("global", `{"enforce_block":true,"apps":[{"kind":"path","value":"c:\\a\\"}],"allow_urls":["A.org"],"fail_mode":"LOCK"}`, nil)
		r, _ := x.CreatePolicy("room", `{"apps":[{"kind":"path","value":"C:\\A\\"},{"kind":"hash","value":"ff"}],"schedule":[{"days":[0,1,2,3,4],"from":"08:00","to":"20:00"}]}`, nil)
		rg, _ := x.CreatePolicy("students", `{"features":{"screenshots":false},"block_urls":["x.com"]}`, nil)
		u, _ := x.CreatePolicy("user-override", `{"enforce_block":false,"fail_mode":"GRACE"}`, nil)
		gid, _ := x.CreateRoleGroup("students", &rg)
		x.Assign(store.TargetGlobal, "", g, 0)
		x.Assign(store.TargetStationGroup, "room-a", r, 0)
		var err error
		uid, err = x.CreateUser("5", "h", store.UserFields{Active: true, RoleGroupID: &gid})
		if err != nil {
			return err
		}
		return x.Assign(store.TargetUser, "1", u, 0)
	})
	if err != nil {
		t.Fatal(err)
	}
	st.WithTx(ctx, func(x *store.Tx) error {
		e, err := Compute(x, "LAB-01", 0)
		if err != nil {
			t.Fatal(err)
		}
		// case-insensitive dedupe of the same path from two levels
		if len(e.Apps.Apps) != 2 || !e.Apps.EnforceBlock || e.FailMode != protocol.FailLock || len(e.Schedule) != 1 || !e.Features[store.FeatScreenshots] {
			t.Fatalf("station only: %+v", e)
		}
		e, _ = Compute(x, "LAB-01", uid)
		if e.Apps.EnforceBlock || e.FailMode != protocol.FailGrace || e.Features[store.FeatScreenshots] || e.BlockURLs[0] != "x.com" || e.AllowURLs[0] != "a.org" {
			t.Fatalf("with user: %+v", e)
		}
		if len(e.Sources) != 4 || e.Sources[3] != "user-override" {
			t.Fatalf("sources %v", e.Sources)
		}
		signer, _ := pki.NewSigner()
		s1, p1, _ := Issue(x, signer, "LAB-01", uid)
		s2, p2, _ := Issue(x, signer, "LAB-01", uid)
		ring := protocol.Keyring{signer.KeyID: signer.Public()}
		if _, err := protocol.VerifyPolicy(ring, s1, "LAB-01", 0); err != nil {
			t.Fatal(err)
		}
		if p2.Version <= p1.Version {
			t.Fatal("versions must grow")
		}
		if _, err := protocol.VerifyPolicy(ring, s1, "LAB-01", p2.Version); err != protocol.ErrRollback {
			t.Fatal("rollback accepted")
		}
		_ = s2
		return nil
	})
}

func TestParseRejects(t *testing.T) {
	for _, b := range []string{`{"apps":[{"kind":"exe","value":"x"}]}`, `{"fail_mode":"OPEN"}`, `{"features":{"nope":true}}`, `{"surprise":1}`, `{"apps":[{"kind":"path","value":" "}]}`} {
		if _, err := Parse(b); err == nil {
			t.Errorf("accepted %s", b)
		}
	}
}

func TestScheduleAllowed(t *testing.T) {
	loc, _ := time.LoadLocation("Asia/Jerusalem")
	ws := []protocol.Window{{Days: []int{2}, From: "08:00", To: "20:00"}}
	tue10 := time.Date(2026, 11, 10, 10, 0, 0, 0, loc)
	if !protocol.Allowed(ws, tue10) || protocol.Allowed(ws, tue10.Add(11*time.Hour)) || protocol.Allowed(ws, tue10.AddDate(0, 0, 1)) || !protocol.Allowed(nil, tue10) {
		t.Fatal("schedule")
	}
}

func TestAppCatalog(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	st.WithTx(ctx, func(x *store.Tx) error {
		for _, bad := range []store.CatalogApp{
			{Name: "x", Path: "chrome.exe"},                          // a bare name
			{Name: "x", Path: `C:\Users\kiosk\Downloads\chrome.exe`}, // user-writable
			{Name: "x", Path: `C:\ProgramData\x\a.exe`},              // user-writable
			{Name: "x", Path: `C:\Program Files\..\Users\a.exe`},     // escape
			{Name: "x", Path: `C:\Program Files\Google\Chrome\chrome.exe`, SHA256: "zz"},
			{Name: "", Path: `C:\Program Files\a.exe`},
		} {
			if _, err := x.CreateApp(bad); err == nil {
				t.Errorf("accepted %+v", bad)
			}
		}
		x.CreateStation("LAB-01", "", "")
		uid, _ := x.CreateUser("1", "h", store.UserFields{Active: true})
		other, _ := x.CreateUser("2", "h", store.UserFields{Active: true})
		x.CreateApp(store.CatalogApp{Name: "Word", Path: `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`, ForAll: true})
		chrome, err := x.CreateApp(store.CatalogApp{Name: "Chrome", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`, SHA256: strings.Repeat("ab", 32)})
		if err != nil {
			t.Fatal(err)
		}
		if err := x.SetUserApps(uid, []int64{chrome, 999}); err != nil {
			t.Fatal(err)
		}
		e, _ := Compute(x, "LAB-01", uid)
		if len(e.Apps.Apps) != 2 || e.Apps.Apps[0].SHA256 == "" && e.Apps.Apps[1].SHA256 == "" {
			t.Fatalf("user with chrome: %+v", e.Apps.Apps)
		}
		e, _ = Compute(x, "LAB-01", other)
		if len(e.Apps.Apps) != 1 || e.Apps.Apps[0].AppName != "Word" {
			t.Fatalf("other user sees only the for-all app: %+v", e.Apps.Apps)
		}
		if ids, _ := x.UserAppIDs(uid); len(ids) != 1 {
			t.Fatalf("unknown app id must be ignored: %v", ids)
		}
		return nil
	})
}

// Office macros by level: everyone on, one station off, one user on again there.
func TestOfficeMacrosByLevel(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	var uid, other int64
	err = st.WithTx(ctx, func(x *store.Tx) error {
		x.CreateStation("LAB-01", "", "")
		x.CreateStation("LAB-02", "", "")
		off, _ := x.CreatePolicy("no macros here", `{"features":{"office_macros":false}}`, nil)
		on, _ := x.CreatePolicy("teacher macros", `{"features":{"office_macros":true}}`, nil)
		x.Assign(store.TargetStation, "LAB-01", off, 0)
		var err error
		if uid, err = x.CreateUser("7", "h", store.UserFields{Active: true}); err != nil {
			return err
		}
		if other, err = x.CreateUser("8", "h", store.UserFields{Active: true}); err != nil {
			return err
		}
		return x.Assign(store.TargetUser, strconv.FormatInt(uid, 10), on, 0)
	})
	if err != nil {
		t.Fatal(err)
	}
	st.WithTx(ctx, func(x *store.Tx) error {
		check := func(station string, user int64, want bool) {
			e, err := Compute(x, station, user)
			if err != nil {
				t.Fatal(err)
			}
			if e.Features[store.FeatOfficeMacros] != want {
				t.Errorf("%s user %d: macros %v, want %v", station, user, e.Features[store.FeatOfficeMacros], want)
			}
		}
		check("LAB-02", other, true) // everyone: on (default)
		check("LAB-01", other, false)
		check("LAB-01", uid, true) // the user's policy is more specific than the station's
		return nil
	})
}
