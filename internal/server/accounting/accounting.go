// Package accounting is the server-side authority for sessions, time, credit
// and quotas (spec FR-ACC1..5, FR-K5, decision 8 in PLAN-v2.md).
//
// The station only reports; the server opens and closes sessions, charges from
// verified heartbeats, and tells the station how many seconds are left.
//
// Charging model:
//   - each heartbeat charges the seconds since last_charge_at (Tick);
//   - lobby (personal area) time is not billable unless lobby_counts_time is on;
//   - time billing takes seconds from remaining_time_sec, credit billing takes
//     price_per_minute from credit_agorot (sub-agora remainders carry over, so
//     the total never drifts); either can be switched off;
//   - quotas (daily/weekly/monthly/total) count billable seconds in usage_log in
//     the configured timezone, independent of billing;
//   - when the allowance hits zero the session ends with time_expired;
//   - a station that stops sending heartbeats has its session closed at the
//     last verified heartbeat (+ session_grace_sec), never later (FR-ACC2).
package accounting

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"time"
	_ "time/tzdata" // quota windows need zone data on Windows

	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/passwd"
	"lab-monitor/internal/server/policy"
	"lab-monitor/internal/server/store"
)

// Unlimited is returned as the allowance when nothing limits the session.
const Unlimited int64 = math.MaxInt32

// Login failure codes (shown to the user by the Shell; never reveal which part was wrong).
var (
	ErrBadCredentials = errors.New("bad_credentials")
	ErrLocked         = errors.New("locked")
	ErrInactive       = errors.New("inactive")
	ErrNotYetValid    = errors.New("not_yet_valid")
	ErrExpired        = errors.New("expired")
	ErrNoTime         = errors.New("no_time")
	ErrQuota          = errors.New("quota_exceeded")
	ErrConcurrent     = errors.New("already_logged_in")
	ErrStationBlocked = errors.New("station_unavailable")
	ErrSessionClosed  = errors.New("session_closed")
	ErrWrongStation   = errors.New("session belongs to another station")
	ErrOutsideHours   = errors.New("outside_hours")
)

// Engine runs accounting on top of the store.
type Engine struct {
	st *store.Store
}

func New(st *store.Store) *Engine { return &Engine{st: st} }

// cfg is the settings snapshot one transaction works with.
type cfg struct {
	timeBilling, creditBilling, quotas, lobby, lobbyCounts, lockout bool
	price, maxFails, lockSec, grace, offlineAfter, lobbyMax         int64
	concurrent                                                      string
	defQuota                                                        [4]int64 // daily weekly monthly total (0 = none)
	maxDebt                                                         int64
	hours                                                           string
	loc                                                             *time.Location
	weekStart                                                       time.Weekday
}

func loadCfg(t *store.Tx) (cfg, error) {
	var c cfg
	f, err := t.Features()
	if err != nil {
		return c, err
	}
	c.timeBilling, c.creditBilling, c.quotas = f[store.FeatTimeBilling], f[store.FeatCreditBilling], f[store.FeatQuotas]
	c.lobby, c.lobbyCounts, c.lockout = f[store.FeatLobby], f[store.FeatLobbyCountsTime], f[store.FeatUserLoginLockout]
	ints := []struct {
		k string
		p *int64
	}{{store.SetPricePerMinuteAgorot, &c.price}, {store.SetUserMaxFails, &c.maxFails}, {store.SetUserLockSec, &c.lockSec},
		{store.SetSessionGraceSec, &c.grace}, {store.SetOfflineAfterSec, &c.offlineAfter}, {store.SetLobbyMaxSec, &c.lobbyMax},
		{store.SetDefaultQuotaDaily, &c.defQuota[0]}, {store.SetDefaultQuotaWeekly, &c.defQuota[1]},
		{store.SetDefaultQuotaMonthly, &c.defQuota[2]}, {store.SetDefaultQuotaTotal, &c.defQuota[3]}, {store.SetMaxDebtAgorot, &c.maxDebt}}
	for _, i := range ints {
		if *i.p, err = t.SettingInt(i.k); err != nil {
			return c, err
		}
	}
	if c.hours, err = t.Setting(store.SetOpenHours); err != nil {
		return c, err
	}
	if c.concurrent, err = t.Setting(store.SetConcurrentPolicy); err != nil {
		return c, err
	}
	tz, err := t.Setting(store.SetTimezone)
	if err != nil {
		return c, err
	}
	if c.loc, err = time.LoadLocation(tz); err != nil {
		c.loc = time.UTC
	}
	ws, err := t.SettingInt(store.SetWeekStartsOn)
	if err != nil {
		return c, err
	}
	c.weekStart = time.Weekday(ws % 7)
	return c, nil
}

func newSessionID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Quota is one quota's state.
type Quota struct {
	Kind     string `json:"kind"` // daily|weekly|monthly|total
	LimitSec int64  `json:"limit_sec"`
	UsedSec  int64  `json:"used_sec"`
	ResetsAt int64  `json:"resets_at,omitempty"` // 0 for total
	LeftSec  int64  `json:"left_sec"`
}

// windows returns the start/end of the day, week and month containing now.
func windows(c cfg, now int64) (dayS, dayE, weekS, weekE, monS, monE int64) {
	tm := time.Unix(now, 0).In(c.loc)
	d := time.Date(tm.Year(), tm.Month(), tm.Day(), 0, 0, 0, 0, c.loc)
	back := (int(tm.Weekday()) - int(c.weekStart) + 7) % 7
	w := d.AddDate(0, 0, -back)
	m := time.Date(tm.Year(), tm.Month(), 1, 0, 0, 0, 0, c.loc)
	return d.Unix(), d.AddDate(0, 0, 1).Unix(), w.Unix(), w.AddDate(0, 0, 7).Unix(), m.Unix(), m.AddDate(0, 1, 0).Unix()
}

// Limits are what applies to one user: the user's own value, else the group's,
// else the general default. A value of -1 at the user or group level means "none".
type Limits struct {
	Quota    [4]*int64 // daily weekly monthly total, nil = none
	MaxDebt  int64     // credit may go this far below 0
	Hours    []protocol.Window
	LobbyMax int64 // 0 = none
}

func pick(user, group *int64, general int64) *int64 {
	v := user
	if v == nil {
		v = group
	}
	if v != nil {
		if *v < 0 {
			return nil
		}
		x := *v
		return &x
	}
	if general > 0 {
		return &general
	}
	return nil
}

func effLimits(t *store.Tx, c cfg, u store.User) (Limits, error) {
	var g store.RoleGroup
	if u.RoleGroupID != nil {
		var err error
		if g, err = t.RoleGroupByID(*u.RoleGroupID); err != nil && err != store.ErrNotFound {
			return Limits{}, err
		}
	}
	var l Limits
	for i, p := range [4][2]*int64{{u.QuotaDaily, g.QuotaDaily}, {u.QuotaWeekly, g.QuotaWeekly}, {u.QuotaMonthly, g.QuotaMonthly}, {u.QuotaTotal, g.QuotaTotal}} {
		l.Quota[i] = pick(p[0], p[1], c.defQuota[i])
	}
	if d := pick(u.MaxDebtAgorot, g.MaxDebtAgorot, c.maxDebt); d != nil {
		l.MaxDebt = *d
	}
	// lobby: the user's value (0 = none), else the group's, else the setting
	switch {
	case u.LobbyMaxSec != nil:
		l.LobbyMax = *u.LobbyMaxSec
	case g.LobbyMaxSec != nil:
		l.LobbyMax = max(0, *g.LobbyMaxSec)
	default:
		l.LobbyMax = c.lobbyMax
	}
	for _, h := range []*string{u.HoursJSON, g.HoursJSON, &c.hours} {
		if h == nil {
			continue
		}
		ws, set, err := protocol.ParseHours(*h)
		if err != nil || !set {
			continue
		}
		l.Hours = ws
		break
	}
	return l, nil
}

func quotas(t *store.Tx, c cfg, u store.User, now int64) ([]Quota, error) {
	l, err := effLimits(t, c, u)
	if err != nil {
		return nil, err
	}
	dS, dE, wS, wE, mS, mE := windows(c, now)
	defs := []struct {
		kind     string
		lim      *int64
		from, to int64
	}{{"daily", l.Quota[0], dS, dE}, {"weekly", l.Quota[1], wS, wE}, {"monthly", l.Quota[2], mS, mE}, {"total", l.Quota[3], 0, 0}}
	var out []Quota
	for _, d := range defs {
		if d.lim == nil {
			continue
		}
		used, err := t.UsageBetween(u.ID, d.from, 0)
		if err != nil {
			return nil, err
		}
		q := Quota{Kind: d.kind, LimitSec: *d.lim, UsedSec: used, ResetsAt: d.to, LeftSec: max(0, *d.lim-used)}
		out = append(out, q)
	}
	return out, nil
}

// allowance is how many more billable seconds the user may use now.
func allowance(t *store.Tx, c cfg, u store.User, now int64) (int64, []Quota, error) {
	return allowanceX(t, c, u, now, true)
}

// allowanceX: withHours=false leaves the opening hours out (offline usage that
// already happened, or billing up to the closing time itself).
func allowanceX(t *store.Tx, c cfg, u store.User, now int64, withHours bool) (int64, []Quota, error) {
	left := Unlimited
	l, err := effLimits(t, c, u)
	if err != nil {
		return 0, nil, err
	}
	if c.timeBilling {
		left = min(left, u.RemainingTimeSec)
	}
	if c.creditBilling && c.price > 0 {
		left = min(left, max(0, (u.CreditAgorot+l.MaxDebt)*60/c.price))
	}
	// opening hours: the session ends at closing time
	if withHours {
		left = min(left, max(0, protocol.OpenFor(l.Hours, time.Unix(now, 0).In(c.loc), Unlimited)))
	}
	var qs []Quota
	if c.quotas {
		var err error
		if qs, err = quotas(t, c, u, now); err != nil {
			return 0, nil, err
		}
		for _, q := range qs {
			left = min(left, q.LeftSec)
		}
	}
	return left, qs, nil
}

// closingFirst: the opening hours (not the balance or a quota) set this
// allowance, so the station warns "closing in N minutes" rather than "your time".
func closingFirst(t *store.Tx, c cfg, u store.User, now, left int64) bool {
	if left >= Unlimited {
		return false
	}
	l, err := effLimits(t, c, u)
	if err != nil {
		return false
	}
	return protocol.OpenFor(l.Hours, time.Unix(now, 0).In(c.loc), Unlimited) <= left
}

// LoginResult is returned to the station after good credentials.
type LoginResult struct {
	SessionID   string  `json:"session_id"`
	UserID      int64   `json:"user_id"`
	DisplayName string  `json:"display_name"`
	Lobby       bool    `json:"lobby"`       // show the personal area first
	AllowedSec  int64   `json:"allowed_sec"` // billable seconds left
	Closing     bool    `json:"closing,omitempty"` // the limit is the closing time
	KioskAdmin  bool    `json:"kiosk_admin,omitempty"` // may leave the kiosk (the station offers it)
	TimeSec     int64   `json:"time_sec"`    // balances, for the personal area
	CreditAg    int64   `json:"credit_agorot"`
	Quotas      []Quota `json:"quotas,omitempty"`
}

// Login checks credentials and account state and opens a session (lobby or active).
// ConcurrentError: the user is already logged in at another station.
type ConcurrentError struct {
	StationID   string
	Station     string // display name ("עמדה 5") or the ID
	CanTakeover bool
}

func (e *ConcurrentError) Error() string        { return ErrConcurrent.Error() }
func (e *ConcurrentError) Is(target error) bool { return target == ErrConcurrent }

// Login checks credentials and opens a session. force=true disconnects the
// user's other station (only after the user confirmed it, and only if allowed).
func (e *Engine) Login(ctx context.Context, nationalID, password, stationID, sourceIP string, force bool) (LoginResult, error) {
	var res LoginResult
	var failErr error
	err := e.st.WithTx(ctx, func(t *store.Tx) error {
		c, err := loadCfg(t)
		if err != nil {
			return err
		}
		now := t.Now()
		st, err := t.StationByID(stationID)
		if err != nil {
			return err
		}
		if st.Revoked || st.Status == store.StationQuarantined || (st.MaintenanceUntil != nil && *st.MaintenanceUntil > now) {
			failErr = ErrStationBlocked
			return nil
		}
		u, err := t.UserByNationalID(nationalID)
		if errors.Is(err, store.ErrNotFound) {
			passwd.Verify(password, "") // equal timing for unknown users
			failErr = ErrBadCredentials
			_, err = t.Audit(store.ActorUser, store.NormalizeNationalID(nationalID), "login.failed", "station:"+stationID, map[string]string{"why": "unknown_user"}, sourceIP)
			return err
		}
		if err != nil {
			return err
		}
		if u.LockedUntil != nil && *u.LockedUntil > now {
			failErr = ErrLocked
			return nil
		}
		if !passwd.Verify(password, u.PasswordHash) {
			failErr = ErrBadCredentials
			if c.lockout {
				if _, err := t.RecordLoginFailure(u.ID, c.maxFails, c.lockSec); err != nil {
					return err
				}
			}
			_, err = t.Audit(store.ActorUser, fmt.Sprint(u.ID), "login.failed", "station:"+stationID, map[string]string{"why": "password"}, sourceIP)
			return err
		}
		if ok, why := u.CanLogIn(now); !ok {
			failErr = map[string]error{"inactive": ErrInactive, "locked": ErrLocked, "not_yet_valid": ErrNotYetValid, "expired": ErrExpired}[why]
			return nil
		}
		if err := t.ResetLoginFailures(u.ID); err != nil {
			return err
		}
		eff, err := policy.Compute(t, stationID, u.ID)
		if err != nil {
			return err
		}
		if !protocol.Allowed(eff.Schedule, time.Unix(now, 0).In(c.loc)) {
			failErr = ErrOutsideHours
			return nil
		}
		if lim, err := effLimits(t, c, u); err != nil {
			return err
		} else if protocol.OpenFor(lim.Hours, time.Unix(now, 0).In(c.loc), 1) == 0 {
			failErr = ErrOutsideHours
			return nil
		}
		left, qs, err := allowance(t, c, u, now)
		if err != nil {
			return err
		}
		if left <= 0 {
			failErr = ErrNoTime
			for _, q := range qs {
				if q.LeftSec == 0 {
					failErr = ErrQuota
				}
			}
			return nil
		}
		// a session still open on this station is a leftover from a crash (FR-ACC5)
		olds, err := t.OpenSessionsForStation(stationID)
		if err != nil {
			return err
		}
		for _, s := range olds {
			if err := e.close(t, c, s, store.EndCrash, s.LastSeenAt, "system", ""); err != nil {
				return err
			}
		}
		open, err := t.OpenSessionsForUser(u.ID)
		if err != nil {
			return err
		}
		if int64(len(open)) >= u.MaxConcurrent {
			// "ask" (default): tell the user where they are logged in; they may
			// choose to disconnect that station (force). "reject": never. "takeover": always.
			if c.concurrent == "reject" || (c.concurrent != "takeover" && !force) {
				ce := &ConcurrentError{StationID: open[0].StationID, Station: open[0].StationID}
				if st, err := t.StationByID(open[0].StationID); err == nil && st.DisplayName != "" {
					ce.Station = st.DisplayName
				}
				ce.CanTakeover = c.concurrent != "reject"
				failErr = ce
				return nil
			}
			for _, s := range open[:int64(len(open))-u.MaxConcurrent+1] {
				if err := e.close(t, c, s, store.EndReplaced, now, "system", ""); err != nil {
					return err
				}
			}
		}
		s := store.Session{SessionID: newSessionID(), UserID: u.ID, StationID: stationID, StartedAt: now, LastSeenAt: now}
		if c.lobby {
			s.State = store.SessLobby
			if c.lobbyCounts {
				s.LastChargeAt = &now
			}
		} else {
			s.State, s.EnteredAt, s.LastChargeAt = store.SessActive, &now, &now
		}
		if err := t.InsertSession(s); err != nil {
			return err
		}
		if _, err := t.Audit(store.ActorUser, fmt.Sprint(u.ID), "session.start", "station:"+stationID, map[string]string{"session": s.SessionID, "state": s.State}, sourceIP); err != nil {
			return err
		}
		res = LoginResult{SessionID: s.SessionID, UserID: u.ID, DisplayName: u.DisplayName, Lobby: c.lobby,
			AllowedSec: left, Closing: closingFirst(t, c, u, now, left), KioskAdmin: u.KioskAdmin, TimeSec: u.RemainingTimeSec, CreditAg: u.CreditAgorot, Quotas: qs}
		return nil
	})
	if err != nil {
		return LoginResult{}, err
	}
	return res, failErr
}

func (e *Engine) mustOpen(t *store.Tx, sessionID, stationID string) (store.Session, error) {
	s, err := t.SessionByID(sessionID)
	if err != nil {
		return s, err
	}
	if s.StationID != stationID {
		return s, ErrWrongStation
	}
	if s.State == store.SessClosed {
		return s, ErrSessionClosed
	}
	return s, nil
}

// Enter moves the session from the personal area to the computer.
func (e *Engine) Enter(ctx context.Context, sessionID, stationID string) (TickResult, error) {
	var r TickResult
	err := e.st.WithTx(ctx, func(t *store.Tx) error {
		c, err := loadCfg(t)
		if err != nil {
			return err
		}
		s, err := e.mustOpen(t, sessionID, stationID)
		if err != nil {
			return err
		}
		if s.State == store.SessLobby {
			now := t.Now()
			if r, err = e.charge(t, c, &s, now); err != nil {
				return err
			}
			if r.Ended {
				return nil
			}
			s.LobbySeconds = now - s.StartedAt
			s.State, s.EnteredAt, s.LastChargeAt = store.SessActive, &now, &now
			if err := t.SaveSession(s); err != nil {
				return err
			}
		}
		r, err = e.charge(t, c, &s, t.Now())
		return err
	})
	return r, err
}

// TickResult tells the station what to do after a heartbeat.
type TickResult struct {
	AllowedSec int64  `json:"allowed_sec"` // seconds left; the service locks at 0 even if the Shell is dead
	Closing    bool   `json:"closing,omitempty"` // the limit is the closing time, not the balance
	Ended      bool   `json:"ended"`
	EndReason  string `json:"end_reason,omitempty"`
}

// Tick charges an open session from a verified heartbeat.
func (e *Engine) Tick(ctx context.Context, sessionID, stationID string) (TickResult, error) {
	var r TickResult
	err := e.st.WithTx(ctx, func(t *store.Tx) error {
		c, err := loadCfg(t)
		if err != nil {
			return err
		}
		s, err := e.mustOpen(t, sessionID, stationID)
		if err != nil {
			return err
		}
		now := t.Now()
		// heartbeats stopped for longer than the offline threshold: the session
		// already ended at the last verified heartbeat, even if the sweeper hasn't run
		if now-s.LastSeenAt > c.offlineAfter {
			if err := e.close(t, c, s, store.EndStationOffline, s.LastSeenAt+c.grace, "system", ""); err != nil {
				return err
			}
			r = TickResult{Ended: true, EndReason: store.EndStationOffline}
			return nil
		}
		r, err = e.charge(t, c, &s, now)
		return err
	})
	return r, err
}

// charge bills s up to `to`, updates last_seen, and ends it if the allowance is used up.
func (e *Engine) charge(t *store.Tx, c cfg, s *store.Session, to int64) (TickResult, error) {
	if to > s.LastSeenAt {
		s.LastSeenAt = to
	}
	billable := s.State == store.SessActive || (s.State == store.SessLobby && c.lobbyCounts)
	if billable && s.LastChargeAt != nil && to > *s.LastChargeAt {
		want := to - *s.LastChargeAt
		u, err := t.UserByID(s.UserID)
		if err != nil {
			return TickResult{}, err
		}
		// billable up to the closing time: the hours are counted from the start
		// of the interval, the balance and quotas at its end
		left, _, err := allowanceX(t, c, u, to, false)
		if err != nil {
			return TickResult{}, err
		}
		if l, err := effLimits(t, c, u); err == nil {
			left = min(left, max(0, protocol.OpenFor(l.Hours, time.Unix(*s.LastChargeAt, 0).In(c.loc), Unlimited)))
		}
		secs := min(want, left)
		if secs > 0 {
			var wantSec, wantAg int64
			if c.timeBilling {
				wantSec = secs
			}
			if c.creditBilling && c.price > 0 {
				// total cost so far, rounded down; charge only the difference
				wantAg = (s.SecondsUsed+secs)*c.price/60 - s.CostAgorot
			}
			_, tookAg, err := t.ChargeUpToDebt(s.UserID, s.SessionID, wantSec, wantAg, maxDebt(t, c, u), "")
			if err != nil {
				return TickResult{}, err
			}
			s.CostAgorot += tookAg
			s.SecondsUsed += secs
			if err := t.AddUsage(s.UserID, s.SessionID, to, secs); err != nil {
				return TickResult{}, err
			}
		}
		s.LastChargeAt = &to
	}
	u, err := t.UserByID(s.UserID)
	if err != nil {
		return TickResult{}, err
	}
	left, _, err := allowance(t, c, u, to)
	if err != nil {
		return TickResult{}, err
	}
	closing := closingFirst(t, c, u, to, left)
	if billable && left <= 0 {
		why := store.EndTimeExpired
		if closing {
			why = store.EndClosingHours
		}
		if err := e.close(t, c, *s, why, to, "system", ""); err != nil {
			return TickResult{}, err
		}
		return TickResult{Ended: true, EndReason: why}, nil
	}
	return TickResult{AllowedSec: left, Closing: closing}, t.SaveSession(*s)
}

// close charges up to `at` (never past it) and closes the session.
func (e *Engine) close(t *store.Tx, c cfg, s store.Session, reason string, at int64, actor, sourceIP string) error {
	if at < s.LastSeenAt && reason != store.EndStationOffline {
		at = s.LastSeenAt
	}
	if s.LastChargeAt != nil && at > *s.LastChargeAt {
		if _, err := e.charge(t, c, &s, at); err != nil {
			return err
		}
		// charge may itself have closed it (allowance ran out)
		cur, err := t.SessionByID(s.SessionID)
		if err != nil {
			return err
		}
		if cur.State == store.SessClosed {
			return nil
		}
		s = cur
	}
	if s.State == store.SessLobby {
		s.LobbySeconds = max(0, at-s.StartedAt)
	}
	s.State, s.EndedAt, s.EndReason = store.SessClosed, &at, reason
	if err := t.SaveSession(s); err != nil {
		return err
	}
	_, err := t.Audit(store.ActorSystem, actor, "session.end", "station:"+s.StationID,
		map[string]any{"session": s.SessionID, "user": s.UserID, "reason": reason, "seconds": s.SecondsUsed, "agorot": s.CostAgorot}, sourceIP)
	return err
}

// End closes a session now (logout from the station, or an admin forcing it).
func (e *Engine) End(ctx context.Context, sessionID, stationID, reason, actor, sourceIP string) error {
	return e.st.WithTx(ctx, func(t *store.Tx) error {
		c, err := loadCfg(t)
		if err != nil {
			return err
		}
		s, err := t.SessionByID(sessionID)
		if err != nil {
			return err
		}
		if stationID != "" && s.StationID != stationID {
			return ErrWrongStation
		}
		if s.State == store.SessClosed {
			return nil
		}
		at := t.Now()
		if at-s.LastSeenAt > c.offlineAfter {
			at = s.LastSeenAt + c.grace
		}
		return e.close(t, c, s, reason, at, actor, sourceIP)
	})
}

// SweepStale closes sessions whose station stopped sending heartbeats (FR-ACC2).
// Run it every few seconds. Returns how many were closed.
func (e *Engine) SweepStale(ctx context.Context) (int, error) {
	n := 0
	err := e.st.WithTx(ctx, func(t *store.Tx) error {
		c, err := loadCfg(t)
		if err != nil {
			return err
		}
		open, err := t.OpenSessions()
		if err != nil {
			return err
		}
		for _, s := range open {
			if s.State == store.SessLobby {
				if u, err := t.UserByID(s.UserID); err == nil {
					if lim := lobbyLimitTx(t, c, u); lim > 0 && t.Now()-s.StartedAt > lim {
						if err := e.close(t, c, s, store.EndLobbyTimeout, t.Now(), "system", ""); err != nil {
							return err
						}
						n++
						continue
					}
				}
			}
			if t.Now()-s.LastSeenAt > c.offlineAfter {
				if err := e.close(t, c, s, store.EndStationOffline, s.LastSeenAt+c.grace, "system", ""); err != nil {
					return err
				}
				n++
			}
		}
		return nil
	})
	return n, err
}

// lobbyLimit is the personal-area limit for u: the user's own value if set
// (0 = none), else the global setting (0 = none).
func lobbyLimit(c cfg, u store.User) int64 {
	if u.LobbyMaxSec != nil {
		return *u.LobbyMaxSec
	}
	return c.lobbyMax
}

// lobbyLimitTx also looks at the user's group.
func lobbyLimitTx(t *store.Tx, c cfg, u store.User) int64 {
	if l, err := effLimits(t, c, u); err == nil {
		return l.LobbyMax
	}
	return lobbyLimit(c, u)
}

// maxDebt is how far below 0 u's credit may go.
func maxDebt(t *store.Tx, c cfg, u store.User) int64 {
	if l, err := effLimits(t, c, u); err == nil {
		return l.MaxDebt
	}
	return 0
}

// ReportOfflineUsage charges seconds a station used while disconnected in
// GRACE mode (FR-E3, FR-ACC5). The amount is clamped to what the user had, so
// a balance never goes negative; the session must already be closed.
func (e *Engine) ReportOfflineUsage(ctx context.Context, sessionID, stationID string, seconds int64) (int64, error) {
	var took int64
	err := e.st.WithTx(ctx, func(t *store.Tx) error {
		c, err := loadCfg(t)
		if err != nil {
			return err
		}
		s, err := t.SessionByID(sessionID)
		if err != nil {
			return err
		}
		if s.StationID != stationID {
			return ErrWrongStation
		}
		if seconds <= 0 {
			return nil
		}
		// a report can only be accepted once per session
		if s.OfflineReported {
			return nil
		}
		s.OfflineReported = true
		if err := t.SaveSession(s); err != nil {
			return err
		}
		u, err := t.UserByID(s.UserID)
		if err != nil {
			return err
		}
		// the seconds were used while offline, right after the last heartbeat the
		// server saw: they count on that day (its quota), not on the day of the report.
		// Only the balance limits them, not the opening hours now.
		usedAt := min(t.Now(), s.LastSeenAt+seconds)
		if usedAt <= 0 {
			usedAt = t.Now()
		}
		left, _, err := allowanceX(t, c, u, usedAt, false)
		if err != nil {
			return err
		}
		secs := min(seconds, left)
		if secs <= 0 {
			return nil
		}
		var wantSec, wantAg int64
		if c.timeBilling {
			wantSec = secs
		}
		if c.creditBilling && c.price > 0 {
			wantAg = (s.SecondsUsed+secs)*c.price/60 - s.CostAgorot
		}
		_, ag, err := t.ChargeUpToDebt(s.UserID, s.SessionID, wantSec, wantAg, maxDebt(t, c, u), "offline")
		if err != nil {
			return err
		}
		if err := t.AddUsage(s.UserID, s.SessionID, usedAt, secs); err != nil {
			return err
		}
		s.SecondsUsed += secs
		s.CostAgorot += ag
		took = secs
		if err := t.SaveSession(s); err != nil {
			return err
		}
		_, err = t.Audit(store.ActorStation, stationID, "session.offline_usage", "station:"+stationID,
			map[string]any{"session": s.SessionID, "reported": seconds, "charged": secs}, "")
		return err
	})
	return took, err
}

// PersonalArea is what the user sees between login and entering (decision 8).
type PersonalArea struct {
	DisplayName  string              `json:"display_name"`
	TimeSec      int64               `json:"time_sec"`
	CreditAg     int64               `json:"credit_agorot"`
	AllowedSec   int64               `json:"allowed_sec"`
	Quotas       []Quota             `json:"quotas,omitempty"`
	LobbyLeftSec int64               `json:"lobby_left_sec,omitempty"` // 0 = no limit
	Sessions     []store.Session     `json:"sessions"`
	Ledger       []store.LedgerEntry `json:"ledger"`
	Chat         []store.ChatMessage `json:"chat,omitempty"` // the conversation with the administrator
}

// Personal returns the personal-area data for a session's user.
func (e *Engine) Personal(ctx context.Context, sessionID, stationID string) (PersonalArea, error) {
	var p PersonalArea
	err := e.st.WithTx(ctx, func(t *store.Tx) error {
		c, err := loadCfg(t)
		if err != nil {
			return err
		}
		s, err := e.mustOpen(t, sessionID, stationID)
		if err != nil {
			return err
		}
		u, err := t.UserByID(s.UserID)
		if err != nil {
			return err
		}
		left, qs, err := allowance(t, c, u, t.Now())
		if err != nil {
			return err
		}
		ss, err := t.RecentSessions(u.ID, 10)
		if err != nil {
			return err
		}
		l, err := t.LedgerForUser(u.ID, 10)
		if err != nil {
			return err
		}
		for i := range l {
			l[i].IdemKey, l[i].AdminID = "", nil // not for the user's eyes
		}
		var lobbyLeft int64
		if lim := lobbyLimitTx(t, c, u); lim > 0 && s.State == store.SessLobby {
			lobbyLeft = max(1, lim-(t.Now()-s.StartedAt))
		}
		chat, _ := t.ListUserChat(u.ID, 30)
		p = PersonalArea{LobbyLeftSec: lobbyLeft, DisplayName: u.DisplayName, TimeSec: u.RemainingTimeSec, CreditAg: u.CreditAgorot,
			AllowedSec: left, Quotas: qs, Sessions: ss, Ledger: l, Chat: chat}
		return nil
	})
	return p, err
}
