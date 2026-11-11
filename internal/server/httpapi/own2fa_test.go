package httpapi

import "testing"

// An admin turns two-step login off for their own account (password asked
// again), logs in with the password only, and can turn it back on.
func TestOwn2FAOff(t *testing.T) {
	a := newAPI(t)
	a.csrf = a.loginWith2FA(a.cl, "root", "super-secret-1")
	if code, _, _ := a.call("POST", "/api/v1/admin/me/2fa", map[string]any{"enabled": false, "password": "wrong-password"}); code != 403 {
		t.Fatalf("wrong password accepted: %d", code)
	}
	if code, _, raw := a.call("POST", "/api/v1/admin/me/2fa", map[string]any{"enabled": false, "password": "super-secret-1"}); code != 200 {
		t.Fatalf("turn off: %d %s", code, raw)
	}
	cl := newClient()
	code, m, raw := a.do(cl, "", "POST", "/api/v1/admin/login", loginReq{"root", "super-secret-1"})
	if code != 200 || m["next"] != "done" {
		t.Fatalf("password-only login: %d %s", code, raw)
	}
	if _, me, _ := a.do(cl, "", "GET", "/api/v1/admin/me", nil); me["totp_off"] != true {
		t.Fatalf("me: %v", me)
	}
	csrf, _ := m["csrf"].(string)
	if code, _, raw := a.do(cl, csrf, "POST", "/api/v1/admin/me/2fa", map[string]any{"enabled": true, "password": "super-secret-1"}); code != 200 {
		t.Fatalf("turn on: %d %s", code, raw)
	}
	if _, m, _ := a.do(newClient(), "", "POST", "/api/v1/admin/login", loginReq{"root", "super-secret-1"}); m["next"] != "enroll_totp" {
		t.Fatalf("back on = set up again: %v", m["next"])
	}
}
