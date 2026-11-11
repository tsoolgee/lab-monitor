package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTunnelClientIPAndGuard(t *testing.T) {
	req := func(remote, cf, path string) *http.Request {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = remote
		if cf != "" {
			r.Header.Set("Cf-Connecting-Ip", cf)
		}
		return r
	}
	// no tunnel configured (no public panel address): a local process can't forge the address
	TrustTunnel.Store(false)
	if ip := ClientIP(req("127.0.0.1:5000", "203.0.113.7", "/")); ip != "127.0.0.1" {
		t.Fatalf("header trusted without a tunnel: %s", ip)
	}
	TrustTunnel.Store(true)
	defer TrustTunnel.Store(false)
	if ip := ClientIP(req("127.0.0.1:5000", "203.0.113.7", "/")); ip != "203.0.113.7" {
		t.Fatalf("tunnel ip: %s", ip)
	}
	if ip := ClientIP(req("192.168.1.50:5000", "203.0.113.7", "/")); ip != "192.168.1.50" {
		t.Fatalf("forged header from the LAN must be ignored: %s", ip)
	}
	if ip := ClientIP(req("127.0.0.1:5000", "not-an-ip", "/")); ip != "127.0.0.1" {
		t.Fatalf("bad header: %s", ip)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	g := TunnelGuard(ok)
	for path, want := range map[string]int{"/api/v1/station/ws": 403, "/api/v1/enroll": 403, "/api/v1/admin/me": 200, "/": 200} {
		w := httptest.NewRecorder()
		g.ServeHTTP(w, req("127.0.0.1:5000", "203.0.113.7", path))
		if w.Code != want {
			t.Errorf("via tunnel %s: %d want %d", path, w.Code, want)
		}
	}
	w := httptest.NewRecorder()
	g.ServeHTTP(w, req("192.168.1.20:5000", "", "/api/v1/station/ws"))
	if w.Code != 200 {
		t.Error("stations on the LAN must pass")
	}
}
