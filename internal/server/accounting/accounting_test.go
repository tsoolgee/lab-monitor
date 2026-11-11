package accounting

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"lab-monitor/internal/server/passwd"
	"lab-monitor/internal/server/store"
)

var ctx = context.Background()

type env struct {
	t   *testing.T
	st  *store.Store
	e   *Engine
	now int64
	uid int64
}

var fast = passwd.Params{MemoryKiB: 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

// 2026-11-10 10:00 Israel time (a Tuesday)
const t0 = 1794297600

func setup(t *testing.T, feats map[string]bool, sets map[string]string) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	v := &env{t: t, st: st, e: New(st), now: t0}
	st.Now = func() time.Time { return time.Unix(v.now, 0) }
	h, _ := passwd.Hash("pw", fast)
	v.do(func(x *store.Tx) error {
		for k, on := range feats {
			if err := x.SetFeature(k, on); err != nil {
				return err
			}
		}
		for k, val := range sets {
			if err := x.SetSetting(k, val); err != nil {
				return err
			}
		}
		for _, s := range []string{"LAB-01", "LAB-02"} {
			if err := x.CreateStation(s, s, ""); err != nil {
				return err
			}
		}
		v.uid, err = x.CreateUser("111", h, store.UserFields{DisplayName: "דני", Active: true})
		return err
	})
	return v
}

func (v *env) do(fn func(*store.Tx) error) {
	v.t.Helper()
	if err := v.st.WithTx(ctx, fn); err != nil {
		v.t.Fatal(err)
	}
}

func (v *env) topup(sec, ag int64) {
	v.do(func(x *store.Tx) error {
		_, err := x.ApplyLedger(store.LedgerEntry{UserID: v.uid, DeltaTime: sec, DeltaAgorot: ag, Reason: store.ReasonTopup})
		return err
	})
}

func (v *env) user() store.User {
	var u store.User
	v.do(func(x *store.Tx) error { var err error; u, err = x.UserByID(v.uid); return err })
	return u
}

func (v *env) sess(id string) store.Session {
	var s store.Session
	v.do(func(x *store.Tx) error { var err error; s, err = x.SessionByID(id); return err })
	return s
}

func (v *env) login(station string) (LoginResult, error) {
	return v.e.Login(ctx, "111", "pw", station, "10.0.0.1", false)
}

func (v *env) tick(id, station string, adv int64) TickResult {
	v.t.Helper()
	v.now += adv
	r, err := v.e.Tick(ctx, id, station)
	if err != nil {
		v.t.Fatal(err)
	}
	return r
}

func (v *env) reconcile() {
	v.t.Helper()
	v.do(func(x *store.Tx) error {
		m, err := x.ReconcileBalances()
		if len(m) != 0 {
			v.t.Fatalf("ledger mismatch: %+v", m)
		}
		if _, err := x.VerifyAudit(); err != nil {
			v.t.Fatal(err)
		}
		return err
	})
}

func TestLoginFailures(t *testing.T) {
	v := setup(t, nil, map[string]string{store.SetUserMaxFails: "3"})
	v.topup(600, 0)
	if _, err := v.e.Login(ctx, "999", "pw", "LAB-01", "", false); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("unknown user: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, err := v.e.Login(ctx, "111", "bad", "LAB-01", "", false); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("bad pw: %v", err)
		}
	}
	if _, err := v.login("LAB-01"); !errors.Is(err, ErrLocked) {
		t.Fatalf("expected lock: %v", err)
	}
	v.now += 301
	if _, err := v.login("LAB-01"); err != nil {
		t.Fatalf("after lock expiry: %v", err)
	}
}

func TestNoTime(t *testing.T) {
	v := setup(t, nil, nil)
	if _, err := v.login("LAB-01"); !errors.Is(err, ErrNoTime) {
		t.Fatalf("zero balance: %v", err)
	}
}

func TestLobbyNotChargedThenActiveCharged(t *testing.T) {
	v := setup(t, nil, nil)
	v.topup(100, 0)
	r, err := v.login("LAB-01")
	if err != nil || !r.Lobby || r.AllowedSec != 100 {
		t.Fatalf("login: %+v %v", r, err)
	}
	v.tick(r.SessionID, "LAB-01", 5)
	v.tick(r.SessionID, "LAB-01", 5) // 10 s in the lobby
	if u := v.user(); u.RemainingTimeSec != 100 {
		t.Fatalf("lobby was charged: %d", u.RemainingTimeSec)
	}
	if _, err := v.e.Enter(ctx, r.SessionID, "LAB-01"); err != nil {
		t.Fatal(err)
	}
	tr := v.tick(r.SessionID, "LAB-01", 5)
	if tr.AllowedSec != 95 || v.user().RemainingTimeSec != 95 {
		t.Fatalf("active charge: %+v %d", tr, v.user().RemainingTimeSec)
	}
	for i := 0; i < 18; i++ {
		v.tick(r.SessionID, "LAB-01", 5)
	}
	tr = v.tick(r.SessionID, "LAB-01", 5)
	if !tr.Ended || tr.EndReason != store.EndTimeExpired {
		t.Fatalf("should expire: %+v", tr)
	}
	s := v.sess(r.SessionID)
	if s.State != store.SessClosed || s.SecondsUsed != 100 || s.LobbySeconds != 10 || v.user().RemainingTimeSec != 0 {
		t.Fatalf("closed: %+v bal %d", s, v.user().RemainingTimeSec)
	}
	if _, err := v.e.Tick(ctx, r.SessionID, "LAB-01"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("tick after close: %v", err)
	}
	v.reconcile()
}

func TestLobbyCountsWhenSwitchedOn(t *testing.T) {
	v := setup(t, map[string]bool{store.FeatLobbyCountsTime: true}, nil)
	v.topup(100, 0)
	r, _ := v.login("LAB-01")
	v.tick(r.SessionID, "LAB-01", 10)
	if v.user().RemainingTimeSec != 90 {
		t.Fatalf("lobby should be charged: %d", v.user().RemainingTimeSec)
	}
}

func TestNoLobby(t *testing.T) {
	v := setup(t, map[string]bool{store.FeatLobby: false}, nil)
	v.topup(100, 0)
	r, _ := v.login("LAB-01")
	if r.Lobby {
		t.Fatal("lobby off")
	}
	v.tick(r.SessionID, "LAB-01", 7)
	if v.user().RemainingTimeSec != 93 {
		t.Fatal(v.user().RemainingTimeSec)
	}
}

func TestCreditBillingNoDrift(t *testing.T) {
	// 1 ₪ (100 agorot) per minute, no time billing
	v := setup(t, map[string]bool{store.FeatTimeBilling: false, store.FeatCreditBilling: true, store.FeatLobby: false},
		map[string]string{store.SetPricePerMinuteAgorot: "100"})
	v.topup(0, 1000) // 10 ₪ = 600 s
	r, err := v.login("LAB-01")
	if err != nil || r.AllowedSec != 600 {
		t.Fatalf("%+v %v", r, err)
	}
	for i := 0; i < 90; i++ { // 90 * 1 s: each tick costs 1.67 agorot, must total exactly 150
		v.tick(r.SessionID, "LAB-01", 1)
	}
	if got := v.user().CreditAgorot; got != 850 {
		t.Fatalf("credit after 90 s: %d want 850", got)
	}
	if s := v.sess(r.SessionID); s.CostAgorot != 150 {
		t.Fatalf("cost %d", s.CostAgorot)
	}
	v.reconcile()
}

func TestStationOfflineClosesAtLastHeartbeat(t *testing.T) {
	v := setup(t, map[string]bool{store.FeatLobby: false}, map[string]string{store.SetSessionGraceSec: "10"})
	v.topup(1000, 0)
	r, _ := v.login("LAB-01")
	v.tick(r.SessionID, "LAB-01", 5) // last verified heartbeat at +5
	v.now += 600                     // station disappears for 10 minutes
	n, err := v.e.SweepStale(ctx)
	if err != nil || n != 1 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	s := v.sess(r.SessionID)
	if s.EndReason != store.EndStationOffline || *s.EndedAt != t0+5+10 || s.SecondsUsed != 15 {
		t.Fatalf("closed wrong: %+v", s)
	}
	if v.user().RemainingTimeSec != 985 {
		t.Fatalf("charged past the last heartbeat: %d", v.user().RemainingTimeSec)
	}
	// a late heartbeat for the closed session is refused
	if _, err := v.e.Tick(ctx, r.SessionID, "LAB-01"); !errors.Is(err, ErrSessionClosed) {
		t.Fatal(err)
	}
	// GRACE: the station reports 60 s it used offline; accepted once
	took, err := v.e.ReportOfflineUsage(ctx, r.SessionID, "LAB-01", 60)
	if err != nil || took != 60 {
		t.Fatalf("offline usage: %d %v", took, err)
	}
	took, _ = v.e.ReportOfflineUsage(ctx, r.SessionID, "LAB-01", 60)
	if took != 0 || v.user().RemainingTimeSec != 925 {
		t.Fatalf("offline usage charged twice: %d", v.user().RemainingTimeSec)
	}
	v.reconcile()
}

func TestTickAfterLongGapClosesInsteadOfCharging(t *testing.T) {
	v := setup(t, map[string]bool{store.FeatLobby: false}, nil)
	v.topup(1000, 0)
	r, _ := v.login("LAB-01")
	tr := v.tick(r.SessionID, "LAB-01", 300) // sweeper never ran
	if !tr.Ended || tr.EndReason != store.EndStationOffline || v.user().RemainingTimeSec != 1000 {
		t.Fatalf("%+v bal %d", tr, v.user().RemainingTimeSec)
	}
}

func TestConcurrentRejectAndTakeover(t *testing.T) {
	v := setup(t, nil, nil)
	v.topup(1000, 0)
	r1, _ := v.login("LAB-01")
	_, err := v.login("LAB-02")
	var ce *ConcurrentError
	if !errors.As(err, &ce) || ce.StationID != "LAB-01" || !ce.CanTakeover {
		t.Fatalf("second station must say where: %v", err)
	}
	// the user confirmed: disconnect the other station
	r2, err := v.e.Login(ctx, "111", "pw", "LAB-02", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if s := v.sess(r1.SessionID); s.State != store.SessClosed || s.EndReason != store.EndReplaced {
		t.Fatalf("first not replaced: %+v", s)
	}
	if _, err := v.e.Tick(ctx, r2.SessionID, "LAB-01"); !errors.Is(err, ErrWrongStation) {
		t.Fatalf("tick from the wrong station: %v", err)
	}
	// "reject": no takeover even when asked
	v.do(func(x *store.Tx) error { return x.SetSetting(store.SetConcurrentPolicy, "reject") })
	if _, err := v.e.Login(ctx, "111", "pw", "LAB-01", "", true); !errors.As(err, &ce) || ce.CanTakeover {
		t.Fatalf("reject: %v", err)
	}
}

func TestCrashLeftoverOnSameStation(t *testing.T) {
	v := setup(t, nil, nil)
	v.topup(1000, 0)
	r1, _ := v.login("LAB-01")
	v.now += 3
	r2, err := v.login("LAB-01") // service restarted, user logs in again
	if err != nil {
		t.Fatal(err)
	}
	if s := v.sess(r1.SessionID); s.EndReason != store.EndCrash || r2.SessionID == r1.SessionID {
		t.Fatalf("%+v", s)
	}
}

func TestQuotas(t *testing.T) {
	v := setup(t, map[string]bool{store.FeatLobby: false}, nil)
	v.topup(100000, 0)
	day := int64(60)
	v.do(func(x *store.Tx) error {
		return x.UpdateUser(v.uid, store.UserFields{DisplayName: "דני", Active: true, QuotaDaily: &day})
	})
	r, _ := v.login("LAB-01")
	for i := 0; i < 5; i++ {
		v.tick(r.SessionID, "LAB-01", 10)
	}
	tr := v.tick(r.SessionID, "LAB-01", 30) // only 10 more allowed
	if !tr.Ended || v.sess(r.SessionID).SecondsUsed != 60 {
		t.Fatalf("daily quota: %+v used %d", tr, v.sess(r.SessionID).SecondsUsed)
	}
	if _, err := v.login("LAB-01"); !errors.Is(err, ErrQuota) {
		t.Fatalf("same day: %v", err)
	}
	v.now += 24 * 3600 // next day the quota resets
	r2, err := v.login("LAB-01")
	if err != nil || r2.AllowedSec != 60 {
		t.Fatalf("next day: %+v %v", r2, err)
	}
	v.reconcile()
}

func TestQuotaWindowsInTimezone(t *testing.T) {
	loc, _ := time.LoadLocation("Asia/Jerusalem")
	c := cfg{loc: loc, weekStart: time.Sunday}
	dS, dE, wS, _, mS, _ := windows(c, t0)
	if time.Unix(dS, 0).In(loc).Format("2006-01-02 15:04") != "2026-11-10 00:00" || dE-dS != 86400 {
		t.Fatal("day", time.Unix(dS, 0).In(loc))
	}
	if w := time.Unix(wS, 0).In(loc); w.Weekday() != time.Sunday || w.Day() != 8 {
		t.Fatal("week", w)
	}
	if time.Unix(mS, 0).In(loc).Day() != 1 {
		t.Fatal("month")
	}
}

func TestEndAndPersonal(t *testing.T) {
	v := setup(t, nil, nil)
	v.topup(500, 0)
	r, _ := v.login("LAB-01")
	p, err := v.e.Personal(ctx, r.SessionID, "LAB-01")
	if err != nil || p.DisplayName != "דני" || p.TimeSec != 500 || len(p.Ledger) != 1 || len(p.Sessions) != 1 {
		t.Fatalf("personal: %+v %v", p, err)
	}
	v.e.Enter(ctx, r.SessionID, "LAB-01")
	v.now += 4
	if err := v.e.End(ctx, r.SessionID, "LAB-01", store.EndLogout, "user", ""); err != nil {
		t.Fatal(err)
	}
	if s := v.sess(r.SessionID); s.SecondsUsed != 4 || s.EndReason != store.EndLogout {
		t.Fatalf("%+v", s)
	}
	v.reconcile()
}

func TestStationBlocked(t *testing.T) {
	v := setup(t, nil, nil)
	v.topup(500, 0)
	v.do(func(x *store.Tx) error { return x.SetStationStatus("LAB-01", store.StationQuarantined) })
	if _, err := v.login("LAB-01"); !errors.Is(err, ErrStationBlocked) {
		t.Fatal(err)
	}
}

func TestLobbyTimeLimit(t *testing.T) {
	v := setup(t, nil, map[string]string{store.SetLobbyMaxSec: "60"})
	v.topup(1000, 0)
	r, _ := v.login("LAB-01")
	p, _ := v.e.Personal(ctx, r.SessionID, "LAB-01")
	if p.LobbyLeftSec != 60 {
		t.Fatalf("left %d", p.LobbyLeftSec)
	}
	v.tick(r.SessionID, "LAB-01", 30)
	v.e.SweepStale(ctx)
	if v.sess(r.SessionID).State != store.SessLobby {
		t.Fatal("closed too early")
	}
	v.tick(r.SessionID, "LAB-01", 16)
	v.tick(r.SessionID, "LAB-01", 15) // heartbeats keep coming: only the lobby limit applies
	v.e.SweepStale(ctx)
	if s := v.sess(r.SessionID); s.State != store.SessClosed || s.EndReason != store.EndLobbyTimeout || s.SecondsUsed != 0 {
		t.Fatalf("lobby timeout: %+v", s)
	}
	// per-user override: 0 = no limit for this user
	zero := int64(0)
	v.do(func(x *store.Tx) error {
		return x.UpdateUser(v.uid, store.UserFields{DisplayName: "דני", Active: true, LobbyMaxSec: &zero})
	})
	r2, _ := v.login("LAB-01")
	v.tick(r2.SessionID, "LAB-01", 5)
	v.now += 120
	v.do(func(x *store.Tx) error { // keep the station "online" so only the lobby rule applies
		s, _ := x.SessionByID(r2.SessionID)
		s.LastSeenAt = v.now
		return x.SaveSession(s)
	})
	v.e.SweepStale(ctx)
	if v.sess(r2.SessionID).State != store.SessLobby {
		t.Fatal("user override ignored")
	}
}

// Usage reported the next day (the station was offline) counts on the day it
// happened: the next day's quota stays whole.
func TestOfflineUsageCountsOnItsDay(t *testing.T) {
	v := setup(t, map[string]bool{store.FeatLobby: false}, map[string]string{store.SetSessionGraceSec: "10"})
	v.topup(100000, 0)
	r, _ := v.login("LAB-01")
	v.tick(r.SessionID, "LAB-01", 5)
	v.now += 600
	v.e.SweepStale(ctx)
	v.now += 24 * 3600 // reported a day later
	if took, err := v.e.ReportOfflineUsage(ctx, r.SessionID, "LAB-01", 600); err != nil || took != 600 {
		t.Fatalf("offline usage: %d %v", took, err)
	}
	var thatDay, today int64
	v.do(func(x *store.Tx) error {
		var err error
		if thatDay, err = x.UsageBetween(v.uid, t0, t0+3600); err != nil {
			return err
		}
		today, err = x.UsageBetween(v.uid, t0+3600, 0)
		return err
	})
	if thatDay < 600 || today != 0 {
		t.Fatalf("offline usage must count on its own day: that hour %d, later %d", thatDay, today)
	}
}
