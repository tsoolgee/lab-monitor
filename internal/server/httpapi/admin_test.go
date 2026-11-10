package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lab-monitor/internal/server/accounting"
	"lab-monitor/internal/server/hub"
	"lab-monitor/internal/server/identity"
	"lab-monitor/internal/server/passwd"
	"lab-monitor/internal/server/store"
	"lab-monitor/internal/server/totp"
)

type api struct {
	t    *testing.T
	srv  *httptest.Server
	st   *store.Store
	cl   *http.Client
	csrf string
}

func newAPI(t *testing.T) *api {
	st, err := store.Open(filepath.Join(t.TempDir(), "k.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	id, _ := identity.Load(ctx, st)
	acct := accounting.New(st)
	h := hub.New(st, id, acct)
	a := NewAdmin(st, id, h, acct)
	a.SecureCookies = false
	mux := http.NewServeMux()
	a.AdminRoutes(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	if err := CreateFirstAdmin(ctx, st, "root", "super-secret-1"); err != nil {
		t.Fatal(err)
	}
	return &api{t: t, srv: srv, st: st, cl: newClient()}
}

func newClient() *http.Client {
	j, _ := cookiejar.New(nil)
	return &http.Client{Jar: j}
}

func (a *api) do(cl *http.Client, csrf, method, path string, body any) (int, map[string]any, []byte) {
	a.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, a.srv.URL+path, rd)
	if csrf != "" {
		req.Header.Set(csrfHeader, csrf)
	}
	resp, err := cl.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	m := map[string]any{}
	json.Unmarshal(raw, &m)
	return resp.StatusCode, m, raw
}

func (a *api) call(method, path string, body any) (int, map[string]any, []byte) {
	return a.do(a.cl, a.csrf, method, path, body)
}

// loginWith2FA does the full first login: password -> enroll TOTP -> code.
func (a *api) loginWith2FA(cl *http.Client, user, pw string) string {
	a.t.Helper()
	code, m, raw := a.do(cl, "", "POST", "/api/v1/admin/login", loginReq{user, pw})
	if code != 200 {
		a.t.Fatalf("login %d %s", code, raw)
	}
	var secret string
	switch m["next"] {
	case "enroll_totp":
		secret = m["secret"].(string)
		if !strings.HasPrefix(m["otpauth_url"].(string), "otpauth://totp/") {
			a.t.Fatal("otpauth url")
		}
	case "totp":
		a.st.WithTx(context.Background(), func(t *store.Tx) error {
			ad, _ := t.AdminByUsername(user)
			secret = ad.TOTPSecret
			return nil
		})
	default:
		a.t.Fatalf("next %v", m["next"])
	}
	c, _ := totp.Code(secret, totp.Step(time.Now()))
	code, m, raw = a.do(cl, "", "POST", "/api/v1/admin/login/totp", totpReq{m["pending"].(string), c})
	if code != 200 {
		a.t.Fatalf("totp %d %s", code, raw)
	}
	return m["csrf"].(string)
}

func TestAdminLoginAnd2FA(t *testing.T) {
	a := newAPI(t)
	if code, m, _ := a.call("POST", "/api/v1/admin/login", loginReq{"root", "wrong"}); code != 401 || m["code"] != "bad_credentials" {
		t.Fatalf("bad pw: %d %v", code, m)
	}
	if code, _, _ := a.call("GET", "/api/v1/admin/me", nil); code != 401 {
		t.Fatal("me without session")
	}
	a.csrf = a.loginWith2FA(a.cl, "root", "super-secret-1")
	code, m, _ := a.call("GET", "/api/v1/admin/me", nil)
	if code != 200 || m["role"] != store.RoleSuperAdmin {
		t.Fatalf("me %d %v", code, m)
	}
	// second login: TOTP already enrolled -> asks for a code; the same code can't be reused
	cl2 := newClient()
	code, m, _ = a.do(cl2, "", "POST", "/api/v1/admin/login", loginReq{"root", "super-secret-1"})
	if m["next"] != "totp" || m["secret"] != nil {
		t.Fatalf("second login must not re-show the secret: %v", m)
	}
	var secret string
	a.st.WithTx(context.Background(), func(x *store.Tx) error { ad, _ := x.AdminByUsername("root"); secret = ad.TOTPSecret; return nil })
	used, _ := totp.Code(secret, totp.Step(time.Now()))
	if code, m, _ := a.do(cl2, "", "POST", "/api/v1/admin/login/totp", totpReq{m["pending"].(string), used}); code != 401 || m["code"] != "bad_code" {
		t.Fatalf("reused code: %d %v", code, m)
	}
	// write without CSRF header is refused
	if code, m, _ := a.do(a.cl, "", "POST", "/api/v1/admin/stations", stationReq{StationID: "LAB-01"}); code != 403 || m["code"] != "csrf" {
		t.Fatalf("csrf: %d %v", code, m)
	}
	// logout kills the session
	a.call("POST", "/api/v1/admin/logout", nil)
	if code, _, _ := a.call("GET", "/api/v1/admin/me", nil); code != 401 {
		t.Fatal("after logout")
	}
}

func TestAdminLockout(t *testing.T) {
	a := newAPI(t)
	for i := 0; i < adminMaxFails; i++ {
		a.call("POST", "/api/v1/admin/login", loginReq{"root", "bad"})
	}
	if code, m, _ := a.call("POST", "/api/v1/admin/login", loginReq{"root", "super-secret-1"}); code != 401 || m["code"] != "locked" {
		t.Fatalf("lockout: %d %v", code, m)
	}
}

func TestAdminWorkflowAndRoles(t *testing.T) {
	a := newAPI(t)
	a.csrf = a.loginWith2FA(a.cl, "root", "super-secret-1")

	if code, _, raw := a.call("POST", "/api/v1/admin/stations", stationReq{StationID: "LAB-01", DisplayName: "עמדה 1", Group: "room-a"}); code != 200 {
		t.Fatalf("station %s", raw)
	}
	code, m, _ := a.call("POST", "/api/v1/admin/stations/LAB-01/token", nil)
	if code != 200 || m["token"] == "" {
		t.Fatalf("token %v", m)
	}
	code, m, raw := a.call("POST", "/api/v1/admin/users", map[string]any{"national_id": "123456782", "password": "1234", "display_name": "יעל"})
	if code != 200 {
		t.Fatalf("user %s", raw)
	}
	uid := int64(m["id"].(float64))
	topup := ledgerReq{DeltaTimeSec: 3600, Reason: store.ReasonTopup, IdemKey: "click-1"}
	a.call("POST", "/api/v1/admin/users/1/ledger", topup)
	code, m, _ = a.call("POST", "/api/v1/admin/users/1/ledger", topup) // double click
	if code != 200 || m["Duplicate"] != true {
		t.Fatalf("idempotent topup: %v", m)
	}
	if code, m, _ := a.call("POST", "/api/v1/admin/users/1/ledger", ledgerReq{DeltaTimeSec: -9999, Reason: store.ReasonAdjust, IdemKey: "x"}); code != 409 || m["code"] != "insufficient_balance" {
		t.Fatalf("negative: %d %v", code, m)
	}
	_, _, raw = a.call("GET", "/api/v1/admin/users", nil)
	if !bytes.Contains(raw, []byte(`"time_sec":3600`)) || bytes.Contains(raw, []byte("argon2")) {
		t.Fatalf("users list: %s", raw)
	}
	if code, m, _ := a.call("POST", "/api/v1/admin/policies", map[string]any{"name": "base", "body": map[string]any{"fail_mode": "OPEN"}}); code != 400 || m["code"] != "bad_policy" {
		t.Fatalf("bad policy accepted: %v", m)
	}
	code, m, _ = a.call("POST", "/api/v1/admin/policies", map[string]any{"name": "base", "body": map[string]any{"allow_urls": []string{"wikipedia.org"}}})
	pid := m["id"].(float64)
	a.call("POST", "/api/v1/admin/assignments", assignReq{TargetType: store.TargetStationGroup, TargetID: "room-a", PolicyID: int64(pid)})
	_, _, raw = a.call("GET", "/api/v1/admin/policy-preview?station=LAB-01", nil)
	if !bytes.Contains(raw, []byte("wikipedia.org")) {
		t.Fatalf("preview %s", raw)
	}
	a.call("PUT", "/api/v1/admin/policies/1", map[string]any{"name": "base", "body": map[string]any{"allow_urls": []string{"x.org"}}})
	if code, m, _ := a.call("POST", "/api/v1/admin/policies/1/rollback", map[string]int64{"version": 1}); code != 200 || m["version"].(float64) != 3 {
		t.Fatalf("rollback %v", m)
	}
	if code, _, raw := a.call("PUT", "/api/v1/admin/exit-password", map[string]string{"scope": "*", "password": "123"}); code != 400 {
		t.Fatalf("short exit pw %s", raw)
	}
	hub.ExitHashParams = passwd.Params{MemoryKiB: 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}
	defer func() { hub.ExitHashParams = passwd.Strong }()
	if code, _, raw := a.call("PUT", "/api/v1/admin/exit-password", map[string]string{"scope": "LAB-01", "password": "יציאה123"}); code != 200 {
		t.Fatalf("exit pw %s", raw)
	}
	_, _, raw = a.call("GET", "/api/v1/admin/exit-password", nil)
	if !bytes.Contains(raw, []byte(`"scope":"LAB-01"`)) || bytes.Contains(raw, []byte("argon2")) {
		t.Fatalf("exit list leaks hash or missing: %s", raw)
	}
	if code, _, raw := a.call("PUT", "/api/v1/admin/settings", map[string]any{"features": map[string]bool{"lobby": false}, "settings": map[string]string{"heartbeat_sec": "7"}}); code != 200 {
		t.Fatalf("settings %s", raw)
	}
	code, m, _ = a.call("POST", "/api/v1/admin/commands", commandReq{StationIDs: []string{"LAB-01", "NOPE"}, Type: "LockStation"})
	if code != 200 {
		t.Fatal(code)
	}
	if code, _, _ := a.call("POST", "/api/v1/admin/commands", commandReq{StationIDs: []string{"LAB-01"}, Type: "RunShell"}); code != 400 {
		t.Fatal("unknown command accepted")
	}

	// ForceLogoff ends the open session on the server too
	if _, err := accounting.New(a.st).Login(context.Background(), "123456782", "1234", "LAB-01", "", false); err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		c, _, _ := a.call("POST", "/api/v1/admin/commands", commandReq{StationIDs: []string{"LAB-01"}, Type: "ForceLogoff"})
		done <- c
	}()
	select {
	case c := <-done:
		if c != 200 {
			t.Fatal(c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ForceLogoff hung")
	}
	_, _, raw = a.call("GET", "/api/v1/admin/sessions", nil)
	if string(bytes.TrimSpace(raw)) != "null" && string(bytes.TrimSpace(raw)) != "[]" {
		t.Fatalf("session still open: %s", raw)
	}

	// a Support admin can lock but not reboot, and can't touch users or the exit password
	a.call("POST", "/api/v1/admin/admins", map[string]string{"username": "helper", "password": "helper-pass-1", "role": store.RoleSupport})
	sup := newClient()
	csrf := a.loginWith2FA(sup, "helper", "helper-pass-1")
	if code, _, _ := a.do(sup, csrf, "POST", "/api/v1/admin/commands", commandReq{StationIDs: []string{"LAB-01"}, Type: "LockStation"}); code != 200 {
		t.Fatal("support lock")
	}
	script := json.RawMessage(`{"script":"whoami"}`)
	if code, _, _ := a.do(sup, csrf, "POST", "/api/v1/admin/commands", commandReq{StationIDs: []string{"LAB-01"}, Type: "RunScript", Params: script}); code != 403 {
		t.Fatal("support must not run PowerShell")
	}
	if code, m, _ := a.call("POST", "/api/v1/admin/commands", commandReq{StationIDs: []string{"LAB-01"}, Type: "RunScript", Params: script}); code != 403 || m["code"] != "scripts_disabled" {
		t.Fatalf("scripts off by default: %d %v", code, m)
	}
	if code, _, _ := a.do(sup, csrf, "POST", "/api/v1/admin/commands", commandReq{StationIDs: []string{"LAB-01"}, Type: "RebootHost"}); code != 403 {
		t.Fatal("support reboot")
	}
	for _, c := range []struct{ m, p string }{{"POST", "/api/v1/admin/users"}, {"PUT", "/api/v1/admin/exit-password"}, {"GET", "/api/v1/admin/audit"}, {"GET", "/api/v1/admin/admins"}} {
		if code, _, _ := a.do(sup, csrf, c.m, c.p, map[string]string{}); code != 403 {
			t.Fatalf("support %s %s: %d", c.m, c.p, code)
		}
	}
	// the last SuperAdmin can't be demoted
	if code, m, _ := a.call("PUT", "/api/v1/admin/admins/1", map[string]any{"role": store.RoleReadOnly}); code != 409 || m["code"] != "last_superadmin" {
		t.Fatalf("last superadmin: %d %v", code, m)
	}
	_, m, _ = a.call("GET", "/api/v1/admin/audit/verify", nil)
	if m["ok"] != true || m["rows"].(float64) < 10 {
		t.Fatalf("audit verify %v", m)
	}
	_ = uid
}

func TestIPAllowed(t *testing.T) {
	if !ipAllowed("", "1.2.3.4") || !ipAllowed("10.0.0.0/8, 192.168.1.5", "192.168.1.5") || ipAllowed("10.0.0.0/8", "11.0.0.1") {
		t.Fatal("ipAllowed")
	}
}
