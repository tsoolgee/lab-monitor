package accounting

import (
	"errors"
	"testing"
	"time"

	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/store"
)

func i64(v int64) *int64 { return &v }
func str(s string) *string { return &s }

// Quotas: the general default applies to everyone, a group overrides it, a
// user overrides the group, and -1 means "no quota" at that level.
func TestLimitsInheritance(t *testing.T) {
	v := setup(t, map[string]bool{store.FeatQuotas: true}, map[string]string{store.SetDefaultQuotaDaily: "3600"})
	var gid int64
	lim := func() Limits {
		var l Limits
		v.do(func(x *store.Tx) error {
			c, _ := loadCfg(x)
			u, _ := x.UserByID(v.uid)
			var err error
			l, err = effLimits(x, c, u)
			return err
		})
		return l
	}
	if q := lim().Quota[0]; q == nil || *q != 3600 {
		t.Fatalf("general default: %v", q)
	}
	v.do(func(x *store.Tx) error {
		var err error
		if gid, err = x.CreateRoleGroup("כיתה א", nil); err != nil {
			return err
		}
		if err := x.UpdateRoleGroup(store.RoleGroup{ID: gid, Name: "כיתה א", QuotaDaily: i64(7200), MaxDebtAgorot: i64(500)}); err != nil {
			return err
		}
		return x.UpdateUser(v.uid, store.UserFields{DisplayName: "דני", Active: true, RoleGroupID: &gid})
	})
	if l := lim(); *l.Quota[0] != 7200 || l.MaxDebt != 500 {
		t.Fatalf("group: %v %d", *l.Quota[0], l.MaxDebt)
	}
	v.do(func(x *store.Tx) error {
		return x.UpdateUser(v.uid, store.UserFields{DisplayName: "דני", Active: true, RoleGroupID: &gid, QuotaDaily: i64(-1), MaxDebtAgorot: i64(0)})
	})
	if l := lim(); l.Quota[0] != nil || l.MaxDebt != 0 {
		t.Fatalf("user override: %v %d", l.Quota[0], l.MaxDebt)
	}
}

// Credit billing may go below zero down to the allowed debt, never further.
func TestDebtLimit(t *testing.T) {
	v := setup(t, map[string]bool{store.FeatCreditBilling: true, store.FeatTimeBilling: false}, map[string]string{
		store.SetPricePerMinuteAgorot: "60", store.SetMaxDebtAgorot: "120"})
	v.topup(0, 60) // 1 minute of credit + 2 minutes of debt
	r, err := v.login("LAB-01")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.e.Enter(ctx, r.SessionID, "LAB-01"); err != nil {
		t.Fatal(err)
	}
	var tr TickResult
	for i := 0; i < 12; i++ { // 2 minutes, a heartbeat every 10 s
		tr = v.tick(r.SessionID, "LAB-01", 10)
	}
	if tr.Ended || tr.AllowedSec != 60 {
		t.Fatalf("after 2 min: %+v", tr)
	}
	for i := 0; i < 6 && !tr.Ended; i++ {
		tr = v.tick(r.SessionID, "LAB-01", 10)
	}
	if !tr.Ended {
		t.Fatalf("debt limit must end the session: %+v", tr)
	}
	if c := v.user().CreditAgorot; c != -120 {
		t.Fatalf("credit %d, want -120", c)
	}
	v.reconcile()
	if _, err := v.login("LAB-01"); err == nil {
		t.Fatal("login with the debt used up")
	}
}

// Opening hours: no login while closed, and a session ends at closing time.
func TestOpeningHours(t *testing.T) {
	// t0 is Tuesday 10:00 Israel time
	v := setup(t, map[string]bool{store.FeatTimeBilling: false}, map[string]string{store.SetOpenHours: `[{"days":[2],"from":"08:00","to":"10:30"}]`})
	r, err := v.login("LAB-01")
	if err != nil {
		t.Fatal(err)
	}
	if r.AllowedSec != 1800 || !r.Closing {
		t.Fatalf("allowed %d closing %v, want 30 minutes until closing", r.AllowedSec, r.Closing)
	}
	v.e.Enter(ctx, r.SessionID, "LAB-01")
	var tr TickResult
	for i := 0; i < 181 && !tr.Ended; i++ {
		tr = v.tick(r.SessionID, "LAB-01", 10)
	}
	if !tr.Ended || tr.EndReason != store.EndClosingHours {
		t.Fatalf("closing time must end the session: %+v", tr)
	}
	if _, err := v.login("LAB-02"); !errors.Is(err, ErrOutsideHours) {
		t.Fatalf("login after closing: %v", err)
	}
	// a user with "always" ignores the general hours
	v.do(func(x *store.Tx) error {
		return x.UpdateUser(v.uid, store.UserFields{DisplayName: "דני", Active: true, HoursJSON: str("always")})
	})
	if _, err := v.login("LAB-02"); err != nil {
		t.Fatalf("user with no hours: %v", err)
	}
}

func TestOpenFor(t *testing.T) {
	loc, _ := time.LoadLocation("Asia/Jerusalem")
	tue := time.Date(2026, 11, 10, 23, 0, 0, 0, loc)
	ws := []protocol.Window{{Days: []int{2}, From: "20:00", To: "24:00"}, {Days: []int{3}, From: "00:00", To: "01:30"}}
	if got := protocol.OpenFor(ws, tue, 1<<40); got != int64(2*3600+1800) {
		t.Fatalf("over midnight: %d", got)
	}
	if got := protocol.OpenFor(ws, tue.Add(-4*time.Hour), 1<<40); got != 0 {
		t.Fatalf("closed: %d", got)
	}
	// DST end day (25/10/2026, clocks go back at 02:00): 20:30 -> 22:00 is 90 minutes
	daily := []protocol.Window{{Days: []int{0, 1, 2, 3, 4, 5, 6}, From: "08:00", To: "22:00"}}
	if got := protocol.OpenFor(daily, time.Date(2026, 10, 25, 20, 30, 0, 0, loc), 1<<40); got != 5400 {
		t.Fatalf("DST end day: %d", got)
	}
	if got := protocol.OpenFor(daily, time.Date(2026, 3, 27, 21, 30, 0, 0, loc), 1<<40); got != 1800 {
		t.Fatalf("DST start day: %d", got)
	}
	// every day unticked = closed all week; "always" = open
	closed, set, err := protocol.ParseHours("[]")
	if err != nil || !set || protocol.OpenFor(closed, tue, 1<<40) != 0 {
		t.Fatalf("[] must be closed: %v %v %v", closed, set, err)
	}
	always, _, _ := protocol.ParseHours("always")
	if protocol.OpenFor(always, tue, 99) != 99 {
		t.Fatal("always must be open")
	}
}

// Printing: charged per sheet from the credit, into the allowed debt, refused beyond it.
func TestChargePrint(t *testing.T) {
	v := setup(t, map[string]bool{store.FeatTimeBilling: false}, map[string]string{
		store.SetPrintPageAgorot: "50", store.SetPrintColorPageAgorot: "200", store.SetMaxDebtAgorot: "100"})
	v.topup(0, 300)
	r, err := v.login("LAB-01")
	if err != nil {
		t.Fatal(err)
	}
	res, err := v.e.ChargePrint(ctx, r.SessionID, "LAB-01", 4, false, "HP · מבחן.docx")
	if err != nil || res.Agorot != 200 || res.LeftAg != 100 {
		t.Fatalf("b&w: %+v %v", res, err)
	}
	if _, err := v.e.ChargePrint(ctx, r.SessionID, "LAB-01", 2, true, ""); !errors.Is(err, ErrNoCredit) {
		t.Fatalf("2 color pages = 4 ₪ > 1 ₪ + 1 ₪ debt: %v", err)
	}
	if res, err := v.e.ChargePrint(ctx, r.SessionID, "LAB-01", 1, true, ""); err != nil || v.user().CreditAgorot != -100 {
		t.Fatalf("into the debt: %+v %v credit %d", res, err, v.user().CreditAgorot)
	}
	if _, err := v.e.ChargePrint(ctx, r.SessionID, "LAB-02", 1, false, ""); !errors.Is(err, ErrWrongStation) {
		t.Fatalf("another station's session: %v", err)
	}
	v.reconcile()
	v.do(func(x *store.Tx) error { return x.SetSetting(store.SetPrintPageAgorot, "0") })
	if res, err := v.e.ChargePrint(ctx, r.SessionID, "LAB-01", 10, false, ""); err != nil || res.Agorot != 0 {
		t.Fatalf("free printing: %+v %v", res, err)
	}
}
