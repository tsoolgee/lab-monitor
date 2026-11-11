package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"lab-monitor/internal/server/accounting"
	"lab-monitor/internal/server/hub"
	"lab-monitor/internal/server/identity"
	"lab-monitor/internal/server/passwd"
	"lab-monitor/internal/server/store"
	"lab-monitor/internal/server/totp"
	"lab-monitor/internal/server/updates"
)

// Permissions (spec 4.5, FR-A2). Every admin endpoint names the one it needs.
const (
	PermView          = "view"
	PermAudit         = "audit"
	PermUsers         = "users"
	PermBalance       = "balance"
	PermCommands      = "commands" // lock/unlock/logoff/message/screenshot/sync
	PermPower         = "power"    // reboot/shutdown/update/revoke credentials/maintenance
	PermPolicy        = "policy"
	PermStations      = "stations" // enroll/revoke/edit stations
	PermSettings      = "settings" // feature switches, settings
	PermAdmins        = "admins"
	PermExitPassword  = "exit_password"
	PermRemoteView    = "remote_view"
	PermRemoteControl = "remote_control"
	PermRunScript     = "run_script" // PowerShell on stations (SuperAdmin only)
)

// RolePerms maps each role to its permissions.
var RolePerms = map[string]map[string]bool{
	store.RoleSuperAdmin: set(PermView, PermAudit, PermUsers, PermBalance, PermCommands, PermPower, PermPolicy,
		PermStations, PermSettings, PermAdmins, PermExitPassword, PermRemoteView, PermRemoteControl, PermRunScript),
	store.RoleOperator: set(PermView, PermAudit, PermUsers, PermBalance, PermCommands, PermPower, PermPolicy,
		PermStations, PermRemoteView, PermRemoteControl),
	store.RoleSupport:  set(PermView, PermCommands, PermRemoteView),
	store.RoleReadOnly: set(PermView),
}

func set(ps ...string) map[string]bool {
	m := map[string]bool{}
	for _, p := range ps {
		m[p] = true
	}
	return m
}

// Admin serves the admin API.
type Admin struct {
	St   *store.Store
	ID   *identity.Identity
	Hub  *hub.Hub
	Acct *accounting.Engine
	// SecureCookies must be true in production (HTTPS). Tests may turn it off.
	SecureCookies bool
	// Updates (T-18): downloaded packages, the running server version, the
	// self-update hook (swap the exe and restart) and the GitHub API base (tests).
	Updates       updates.Store
	ServerVersion string
	SelfUpdate    func(newExe string) error
	GitHubAPI     string
	// DataDir and Started feed the server-status page; Notify sends alerts (alerts.go).
	DataDir  string
	Started  time.Time
	Notifier *Notifier

	loginLim *Limiter
	mu       sync.Mutex
	pending  map[string]*pendingLogin
}

type pendingLogin struct {
	adminID  int64
	expires  time.Time
	attempts int
	enroll   bool
	ip       string
}

// Session limits.
const (
	SessionMaxAge = 12 * time.Hour
	SessionIdle   = 30 * time.Minute
	pendingTTL    = 5 * time.Minute
	adminMaxFails = 5
	adminLockSec  = 15 * 60
	cookieName    = "kiosk_admin"
	csrfHeader    = "X-CSRF-Token"
	totpIssuer    = "Kiosk Lab"
)

func NewAdmin(st *store.Store, id *identity.Identity, h *hub.Hub, acct *accounting.Engine) *Admin {
	return &Admin{St: st, ID: id, Hub: h, Acct: acct, SecureCookies: true,
		loginLim: NewLimiter(10, 15*time.Minute), pending: map[string]*pendingLogin{}}
}

func randToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func tokenHash(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// ipAllowed checks an admin's allowed_ips (comma-separated IPs/CIDRs; empty = any).
func ipAllowed(list, ip string) bool {
	list = strings.TrimSpace(list)
	if list == "" {
		return true
	}
	addr := net.ParseIP(ip)
	for _, p := range strings.Split(list, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.Contains(p, "/") {
			if _, n, err := net.ParseCIDR(p); err == nil && addr != nil && n.Contains(addr) {
				return true
			}
		} else if a := net.ParseIP(p); a != nil && addr != nil && a.Equal(addr) {
			return true
		}
	}
	return false
}

// CreateFirstAdmin is used by the server CLI on first run (no admins yet).
func CreateFirstAdmin(ctx context.Context, st *store.Store, username, password string) error {
	if len(password) < 10 {
		return errors.New("admin password must be at least 10 characters")
	}
	h, err := passwd.Hash(password, passwd.Default)
	if err != nil {
		return err
	}
	return st.WithTx(ctx, func(t *store.Tx) error {
		n, err := t.CountAdmins()
		if err != nil {
			return err
		}
		if n > 0 {
			return errors.New("admins already exist")
		}
		id, err := t.CreateAdmin(username, h, store.RoleSuperAdmin, "")
		if err != nil {
			return err
		}
		_, err = t.Audit(store.ActorSystem, "", "admin.bootstrap", "admin:"+username, map[string]int64{"id": id}, "")
		return err
	})
}

type loginReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type loginResp struct {
	Next       string `json:"next"` // done | totp | enroll_totp
	Pending    string `json:"pending,omitempty"`
	Secret     string `json:"secret,omitempty"`
	OTPAuthURL string `json:"otpauth_url,omitempty"`
	CSRF       string `json:"csrf,omitempty"`
	Role       string `json:"role,omitempty"`
}

func (a *Admin) login(w http.ResponseWriter, r *http.Request) {
	var req loginReq
	if !readJSON(w, r, 4<<10, &req) {
		return
	}
	if !a.loginLim.Allow("ip:"+ip(r)) || !a.loginLim.Allow("user:"+strings.ToLower(req.Username)) {
		fail(w, http.StatusTooManyRequests, "rate_limited")
		return
	}
	var resp loginResp
	code, status := "", 0
	var adminID int64
	err := a.St.WithTx(r.Context(), func(t *store.Tx) error {
		ad, err := t.AdminByUsername(req.Username)
		if errors.Is(err, store.ErrNotFound) {
			passwd.Verify(req.Password, "")
			code, status = "bad_credentials", http.StatusUnauthorized
			_, err = t.Audit(store.ActorAdmin, "", "admin.login_failed", "admin:"+clip(req.Username, 50), map[string]string{"why": "unknown"}, ip(r))
			return err
		}
		if err != nil {
			return err
		}
		if ad.LockedUntil != nil && *ad.LockedUntil > t.Now() {
			code, status = "locked", http.StatusUnauthorized
			return nil
		}
		if ad.Disabled || !passwd.Verify(req.Password, ad.PasswordHash) {
			code, status = "bad_credentials", http.StatusUnauthorized
			if err := t.RecordAdminFailure(ad.ID, adminMaxFails, adminLockSec); err != nil {
				return err
			}
			_, err = t.Audit(store.ActorAdmin, itoa(ad.ID), "admin.login_failed", "admin:"+ad.Username, map[string]string{"why": "password"}, ip(r))
			return err
		}
		if !ipAllowed(ad.AllowedIPs, ip(r)) {
			code, status = "ip_not_allowed", http.StatusForbidden
			_, err = t.Audit(store.ActorAdmin, itoa(ad.ID), "admin.login_failed", "admin:"+ad.Username, map[string]string{"why": "ip"}, ip(r))
			return err
		}
		twoFA, err := t.Feature(store.FeatAdmin2FA)
		if err != nil {
			return err
		}
		adminID = ad.ID
		if !twoFA || ad.TOTPOff {
			resp.Next, resp.Role = "done", ad.Role
			return nil
		}
		p := &pendingLogin{adminID: ad.ID, expires: time.Now().Add(pendingTTL), ip: ip(r)}
		resp.Pending = randToken(24)
		if ad.TOTPConfirmed && ad.TOTPSecret != "" {
			resp.Next = "totp"
		} else {
			secret := totp.NewSecret()
			if err := t.SetAdminTOTP(ad.ID, secret); err != nil {
				return err
			}
			p.enroll = true
			resp.Next, resp.Secret, resp.OTPAuthURL = "enroll_totp", secret, totp.URL(totpIssuer, ad.Username, secret)
		}
		a.mu.Lock()
		a.pending[resp.Pending] = p
		for k, v := range a.pending {
			if time.Now().After(v.expires) {
				delete(a.pending, k)
			}
		}
		a.mu.Unlock()
		return nil
	})
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal")
		return
	}
	if code != "" {
		fail(w, status, code)
		return
	}
	if resp.Next == "done" {
		csrf, err := a.startSession(w, r, adminID)
		if err != nil {
			fail(w, http.StatusInternalServerError, "internal")
			return
		}
		resp.CSRF = csrf
	}
	writeJSON(w, http.StatusOK, resp)
}

type totpReq struct {
	Pending string `json:"pending"`
	Code    string `json:"code"`
}

func (a *Admin) loginTOTP(w http.ResponseWriter, r *http.Request) {
	var req totpReq
	if !readJSON(w, r, 2<<10, &req) {
		return
	}
	a.mu.Lock()
	p := a.pending[req.Pending]
	if p != nil {
		p.attempts++
		if p.attempts > 5 || time.Now().After(p.expires) || p.ip != ip(r) {
			delete(a.pending, req.Pending)
			p = nil
		}
	}
	a.mu.Unlock()
	if p == nil {
		fail(w, http.StatusUnauthorized, "login_expired")
		return
	}
	ok := false
	var role string
	err := a.St.WithTx(r.Context(), func(t *store.Tx) error {
		ad, err := t.AdminByID(p.adminID)
		if err != nil {
			return err
		}
		step, good := totp.Verify(ad.TOTPSecret, req.Code, a.St.Now())
		if good {
			if good, err = t.UseAdminTOTPStep(ad.ID, step); err != nil {
				return err
			}
		}
		if !good {
			_, err := t.Audit(store.ActorAdmin, itoa(ad.ID), "admin.totp_failed", "admin:"+ad.Username, nil, ip(r))
			return err
		}
		ok, role = true, ad.Role
		if p.enroll {
			if _, err := t.Audit(store.ActorAdmin, itoa(ad.ID), "admin.totp_enrolled", "admin:"+ad.Username, nil, ip(r)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal")
		return
	}
	if !ok {
		fail(w, http.StatusUnauthorized, "bad_code")
		return
	}
	a.mu.Lock()
	delete(a.pending, req.Pending)
	a.mu.Unlock()
	csrf, err := a.startSession(w, r, p.adminID)
	if err != nil {
		fail(w, http.StatusInternalServerError, "internal")
		return
	}
	writeJSON(w, http.StatusOK, loginResp{Next: "done", CSRF: csrf, Role: role})
}

func (a *Admin) startSession(w http.ResponseWriter, r *http.Request, adminID int64) (string, error) {
	tok, csrf := randToken(32), randToken(24)
	err := a.St.WithTx(r.Context(), func(t *store.Tx) error {
		if err := t.PruneAdminSessions(); err != nil {
			return err
		}
		if err := t.CreateAdminSession(store.AdminSession{TokenHash: tokenHash(tok), AdminID: adminID, CSRF: csrf,
			ExpiresAt: t.Now() + int64(SessionMaxAge/time.Second), SourceIP: ip(r)}); err != nil {
			return err
		}
		if err := t.AdminLoggedIn(adminID); err != nil {
			return err
		}
		_, err := t.Audit(store.ActorAdmin, itoa(adminID), "admin.login", "", nil, ip(r))
		return err
	})
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, Secure: a.SecureCookies,
		SameSite: http.SameSiteStrictMode, MaxAge: int(SessionMaxAge / time.Second)})
	return csrf, nil
}

// Session is the authenticated admin of a request.
type Session struct {
	Admin store.Admin
	Hash  string
	CSRF  string
	IP    string
}

func (s *Session) can(p string) bool { return RolePerms[s.Admin.Role][p] }

type ctxKey struct{}

// authed wraps a handler: valid session, IP allowed, CSRF on writes, permission.
func (a *Admin) authed(perm string, h func(http.ResponseWriter, *http.Request, *Session)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName)
		if err != nil || c.Value == "" {
			fail(w, http.StatusUnauthorized, "not_logged_in")
			return
		}
		var s *Session
		code := ""
		err = a.St.WithTx(r.Context(), func(t *store.Tx) error {
			hs := tokenHash(c.Value)
			sess, err := t.AdminSessionByHash(hs)
			if errors.Is(err, store.ErrNotFound) {
				code = "not_logged_in"
				return nil
			}
			if err != nil {
				return err
			}
			if sess.ExpiresAt < t.Now() || t.Now()-sess.LastUsed > int64(SessionIdle/time.Second) {
				code = "session_expired"
				return t.DeleteAdminSession(hs)
			}
			ad, err := t.AdminByID(sess.AdminID)
			if err != nil {
				return err
			}
			if ad.Disabled || !ipAllowed(ad.AllowedIPs, ip(r)) {
				code = "not_logged_in"
				return t.DeleteAdminSession(hs)
			}
			s = &Session{Admin: ad, Hash: hs, CSRF: sess.CSRF, IP: ip(r)}
			return t.TouchAdminSession(hs)
		})
		if err != nil {
			fail(w, http.StatusInternalServerError, "internal")
			return
		}
		if code != "" {
			fail(w, http.StatusUnauthorized, code)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get(csrfHeader)), []byte(s.CSRF)) != 1 {
				fail(w, http.StatusForbidden, "csrf")
				return
			}
		}
		if perm != "" && !s.can(perm) {
			fail(w, http.StatusForbidden, "forbidden")
			return
		}
		h(w, r, s)
	}
}

func (a *Admin) logout(w http.ResponseWriter, r *http.Request, s *Session) {
	a.St.WithTx(r.Context(), func(t *store.Tx) error {
		if err := t.DeleteAdminSession(s.Hash); err != nil {
			return err
		}
		_, err := t.Audit(store.ActorAdmin, itoa(s.Admin.ID), "admin.logout", "", nil, s.IP)
		return err
	})
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: a.SecureCookies, SameSite: http.SameSiteStrictMode})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *Admin) me(w http.ResponseWriter, r *http.Request, s *Session) {
	perms := []string{}
	for p := range RolePerms[s.Admin.Role] {
		perms = append(perms, p)
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": s.Admin.ID, "username": s.Admin.Username, "role": s.Admin.Role,
		"perms": perms, "csrf": s.CSRF, "totp_off": s.Admin.TOTPOff})
}

func itoa(n int64) string { return strconvI(n) }
