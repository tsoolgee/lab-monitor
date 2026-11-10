package store

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"lab-monitor/internal/server/passwd"
)

var ctx = context.Background()

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "kiosk.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	now := time.Unix(1_800_000_000, 0)
	s.Now = func() time.Time { return now }
	return s
}

func tx(t *testing.T, s *Store, fn func(*Tx) error) {
	t.Helper()
	if err := s.WithTx(ctx, fn); err != nil {
		t.Fatal(err)
	}
}

func newUser(t *testing.T, s *Store, nid string) int64 {
	t.Helper()
	var id int64
	tx(t, s, func(x *Tx) error {
		var err error
		id, err = x.CreateUser(nid, "h", UserFields{DisplayName: "u" + nid, Active: true})
		return err
	})
	return id
}

func TestNormalizeNationalID(t *testing.T) {
	for in, want := range map[string]string{"12345678": "012345678", "123-456-789": "123456789", "": "", "1234567890": "", "abc": ""} {
		if got := NormalizeNationalID(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestUsersCRUD(t *testing.T) {
	s := open(t)
	id := newUser(t, s, "12345678")
	err := s.WithTx(ctx, func(x *Tx) error { _, err := x.CreateUser("012345678", "h", UserFields{}); return err })
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate ת.ז.: got %v", err)
	}
	tx(t, s, func(x *Tx) error {
		u, err := x.UserByNationalID("12345678")
		if err != nil || u.ID != id || u.MaxConcurrent != 1 || !u.Active {
			t.Fatalf("lookup: %+v %v", u, err)
		}
		q := int64(3600)
		if err := x.UpdateUser(id, UserFields{DisplayName: "דני", Active: true, QuotaDaily: &q}); err != nil {
			return err
		}
		u, _ = x.UserByID(id)
		if u.DisplayName != "דני" || u.QuotaDaily == nil || *u.QuotaDaily != 3600 || u.QuotaWeekly != nil {
			t.Fatalf("update: %+v", u)
		}
		if err := x.UpdateUser(999, UserFields{}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("update missing: %v", err)
		}
		return nil
	})
}

func TestLoginLockout(t *testing.T) {
	s := open(t)
	id := newUser(t, s, "1")
	tx(t, s, func(x *Tx) error {
		for i := 0; i < 3; i++ {
			if _, err := x.RecordLoginFailure(id, 3, 300); err != nil {
				return err
			}
		}
		u, _ := x.UserByID(id)
		if ok, why := u.CanLogIn(x.Now()); ok || why != "locked" {
			t.Fatalf("expected locked, got %v %q", ok, why)
		}
		if ok, _ := u.CanLogIn(x.Now() + 301); !ok {
			t.Fatal("lock should expire")
		}
		return x.ResetLoginFailures(id)
	})
}

func TestLedgerNoNegative(t *testing.T) {
	s := open(t)
	id := newUser(t, s, "1")
	tx(t, s, func(x *Tx) error {
		r, err := x.ApplyLedger(LedgerEntry{UserID: id, DeltaTime: 600, DeltaAgorot: 1000, Reason: ReasonTopup})
		if err != nil || r.TimeSec != 600 || r.Agorot != 1000 {
			t.Fatalf("topup: %+v %v", r, err)
		}
		return nil
	})
	// overdraw fails and leaves no trace (whole tx rolled back)
	err := s.WithTx(ctx, func(x *Tx) error {
		_, err := x.ApplyLedger(LedgerEntry{UserID: id, DeltaTime: -601, Reason: ReasonAdjust})
		return err
	})
	if !errors.Is(err, ErrInsufficient) {
		t.Fatalf("overdraw: %v", err)
	}
	tx(t, s, func(x *Tx) error {
		took, _, err := x.ChargeUpTo(id, "s1", 900, 0, "")
		if err != nil || took != 600 {
			t.Fatalf("charge clamp: %d %v", took, err)
		}
		took, _, err = x.ChargeUpTo(id, "s1", 10, 0, "")
		if err != nil || took != 0 {
			t.Fatalf("charge empty: %d %v", took, err)
		}
		l, _ := x.LedgerForUser(id, 0)
		if len(l) != 2 || l[0].DeltaTime != -600 || l[0].Reason != ReasonUsage || l[0].SessionID != "s1" {
			t.Fatalf("ledger: %+v", l)
		}
		m, err := x.ReconcileBalances()
		if err != nil || len(m) != 0 {
			t.Fatalf("reconcile: %+v %v", m, err)
		}
		return nil
	})
}

func TestLedgerIdempotent(t *testing.T) {
	s := open(t)
	id := newUser(t, s, "1")
	e := LedgerEntry{UserID: id, DeltaTime: 60, Reason: ReasonTopup, IdemKey: "k1"}
	tx(t, s, func(x *Tx) error {
		if _, err := x.ApplyLedger(e); err != nil {
			return err
		}
		r, err := x.ApplyLedger(e)
		if err != nil || !r.Duplicate || r.TimeSec != 60 {
			t.Fatalf("dup: %+v %v", r, err)
		}
		e2 := e
		e2.DeltaTime = 120
		if _, err := x.ApplyLedger(e2); !errors.Is(err, ErrConflict) {
			t.Fatalf("reuse key for other change: %v", err)
		}
		return nil
	})
}

func TestLedgerAppendOnly(t *testing.T) {
	s := open(t)
	id := newUser(t, s, "1")
	tx(t, s, func(x *Tx) error {
		_, err := x.ApplyLedger(LedgerEntry{UserID: id, DeltaTime: 60, Reason: ReasonTopup})
		return err
	})
	if _, err := s.DB().Exec(`UPDATE ledger SET delta_time_sec=9999`); err == nil {
		t.Fatal("ledger update must fail")
	}
	if _, err := s.DB().Exec(`DELETE FROM ledger`); err == nil {
		t.Fatal("ledger delete must fail")
	}
	// tampering with the balance directly is caught by reconcile
	s.DB().Exec(`UPDATE users SET remaining_time_sec=5000`)
	tx(t, s, func(x *Tx) error {
		m, _ := x.ReconcileBalances()
		if len(m) != 1 || m[0].StoredSec != 5000 || m[0].LedgerSec != 60 {
			t.Fatalf("reconcile: %+v", m)
		}
		return nil
	})
}

func TestConcurrentCharges(t *testing.T) {
	s := open(t)
	id := newUser(t, s, "1")
	tx(t, s, func(x *Tx) error {
		_, err := x.ApplyLedger(LedgerEntry{UserID: id, DeltaTime: 100, Reason: ReasonTopup})
		return err
	})
	var wg sync.WaitGroup
	var mu sync.Mutex
	total := int64(0)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.WithTx(ctx, func(x *Tx) error {
				took, _, err := x.ChargeUpTo(id, "", 7, 0, "")
				mu.Lock()
				total += took
				mu.Unlock()
				return err
			})
		}()
	}
	wg.Wait()
	if total != 100 {
		t.Fatalf("charged %d, want exactly 100", total)
	}
}

func TestAuditChain(t *testing.T) {
	s := open(t)
	tx(t, s, func(x *Tx) error {
		for i := 0; i < 5; i++ {
			if _, err := x.Audit(ActorAdmin, "1", "user.create", "user:1", map[string]any{"i": i}, "10.0.0.5"); err != nil {
				return err
			}
		}
		n, err := x.VerifyAudit()
		if err != nil || n != 5 {
			t.Fatalf("verify: %d %v", n, err)
		}
		p, _ := x.AuditPage(0, 2)
		if len(p) != 2 || p[0].ID != 5 || p[1].ID != 4 {
			t.Fatalf("page: %+v", p)
		}
		return nil
	})
	if _, err := s.DB().Exec(`UPDATE audit_log SET action='x'`); err == nil {
		t.Fatal("audit update must fail")
	}
	if _, err := s.DB().Exec(`DELETE FROM audit_log WHERE id=3`); err == nil {
		t.Fatal("audit delete must fail")
	}
	// an attacker with raw file access drops the triggers and edits a row: detected
	s.DB().Exec(`DROP TRIGGER audit_no_update`)
	s.DB().Exec(`UPDATE audit_log SET target='user:2' WHERE id=3`)
	s.WithTx(ctx, func(x *Tx) error {
		_, err := x.VerifyAudit()
		var b *AuditBroken
		if !errors.As(err, &b) || b.ID != 3 {
			t.Fatalf("tamper not detected: %v", err)
		}
		return nil
	})
}

func TestAuditRollsBackWithChange(t *testing.T) {
	s := open(t)
	boom := errors.New("boom")
	err := s.WithTx(ctx, func(x *Tx) error {
		x.Audit(ActorSystem, "", "a", "", nil, "")
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	tx(t, s, func(x *Tx) error {
		n, err := x.VerifyAudit()
		if n != 0 || err != nil {
			t.Fatalf("rolled back audit row persisted: %d %v", n, err)
		}
		return nil
	})
}

func TestFeaturesAndSettings(t *testing.T) {
	s := open(t)
	tx(t, s, func(x *Tx) error {
		if on, _ := x.Feature(FeatLobbyCountsTime); on {
			t.Fatal("lobby time must default to not counted")
		}
		if err := x.SetFeature(FeatLobbyCountsTime, true); err != nil {
			return err
		}
		if on, _ := x.Feature(FeatLobbyCountsTime); !on {
			t.Fatal("switch not stored")
		}
		if err := x.SetFeature("nope", true); !errors.Is(err, ErrUnknownSetting) {
			t.Fatalf("unknown feature: %v", err)
		}
		f, _ := x.Features()
		if len(f) != len(DefaultFeatures) || !f[FeatLobbyCountsTime] {
			t.Fatalf("features: %v", f)
		}
		if v, _ := x.SettingInt(SetHeartbeatSec); v != 5 {
			t.Fatalf("default heartbeat %d", v)
		}
		if err := x.SetSetting(SetHeartbeatSec, "abc"); err == nil {
			t.Fatal("non-numeric accepted")
		}
		if err := x.SetSetting(SetTimezone, "Europe/London"); err != nil {
			return err
		}
		if v, _ := x.Setting(SetTimezone); v != "Europe/London" {
			t.Fatal("tz")
		}
		return nil
	})
}

func TestReopenKeepsData(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k.db")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	s.WithTx(ctx, func(x *Tx) error { _, err := x.CreateUser("5", "h", UserFields{Active: true}); return err })
	s.Close()
	s, err = Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.WithTx(ctx, func(x *Tx) error {
		if _, err := x.UserByNationalID("5"); err != nil {
			t.Fatal(err)
		}
		return nil
	})
}

func TestPasswd(t *testing.T) {
	p := passwd.Params{MemoryKiB: 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}
	h, err := passwd.Hash("סוד123", p)
	if err != nil {
		t.Fatal(err)
	}
	if !passwd.Verify("סוד123", h) || passwd.Verify("סוד124", h) || passwd.Verify("", h) || passwd.Verify("x", "garbage") {
		t.Fatal("verify")
	}
	if !passwd.NeedsRehash(h, passwd.Default) || passwd.NeedsRehash(h, p) {
		t.Fatal("rehash")
	}
}
