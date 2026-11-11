// Package httpapi exposes the server over HTTPS: station endpoints (mTLS,
// /api/v1/station/...), enrollment (token, no client cert) and, in admin.go,
// the admin panel API (session + 2FA). Errors are structured codes, request
// bodies are size-limited and sensitive endpoints are rate-limited (FR-A1..A3).
package httpapi

import (
	"sync/atomic"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/identity"
	"lab-monitor/internal/server/store"
)

// Limiter is a small fixed-window rate limiter keyed by string (IP, user...).
type Limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string][]time.Time
	now    func() time.Time
}

func NewLimiter(max int, window time.Duration) *Limiter {
	return &Limiter{max: max, window: window, hits: map[string][]time.Time{}, now: time.Now}
}

// Allow records a hit and reports whether it is within the limit.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	h := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if now.Sub(t) < l.window {
			h = append(h, t)
		}
	}
	if len(h) >= l.max {
		l.hits[key] = h
		return false
	}
	l.hits[key] = append(h, now)
	if len(l.hits) > 10000 { // bound memory
		for k, v := range l.hits {
			if len(v) == 0 || now.Sub(v[len(v)-1]) > l.window {
				delete(l.hits, k)
			}
		}
	}
	return true
}

func ip(r *http.Request) string { return ClientIP(r) }

// ClientIP is the address of whoever made the request. Behind a Cloudflare
// tunnel every request arrives from cloudflared on this machine (loopback);
// then, and only then, the real address comes from CF-Connecting-IP. A header
// on a request from anywhere else is ignored (it could be forged).
func ClientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		h = r.RemoteAddr
	}
	if ViaTunnel(r) {
		if cf := net.ParseIP(strings.TrimSpace(r.Header.Get("Cf-Connecting-Ip"))); cf != nil {
			return cf.String()
		}
	}
	return h
}

// fromTunnel: loopback + Cloudflare headers. Blocking on it is always safe
// (whatever the settings), unlike trusting the address the header carries.
func fromTunnel(r *http.Request) bool {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	a := net.ParseIP(h)
	return a != nil && a.IsLoopback() && (r.Header.Get("Cf-Connecting-Ip") != "" || r.Header.Get("Cf-Ray") != "")
}

// TrustTunnel: a tunnel is configured (panel_public_url is set); set at start and on save.
var TrustTunnel atomic.Bool

// ViaTunnel reports a request that came through a local Cloudflare tunnel.
//
// The Cloudflare headers are trusted only after the admin set the panel's
// public address (a tunnel is in use): otherwise any local process could
// forge a client address.
func ViaTunnel(r *http.Request) bool {
	if !TrustTunnel.Load() {
		return false
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	a := net.ParseIP(h)
	return a != nil && a.IsLoopback() && (r.Header.Get("Cf-Connecting-Ip") != "" || r.Header.Get("Cf-Ray") != "")
}

// TunnelGuard blocks the station endpoints for requests that came through the
// tunnel: stations are on the local network and authenticate with mTLS, which a
// tunnel can't carry. Only the admin panel is reachable from outside.
func TunnelGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fromTunnel(r) && (strings.HasPrefix(r.URL.Path, "/api/v1/station/") || r.URL.Path == "/api/v1/enroll") {
			fail(w, http.StatusForbidden, "not_from_outside")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, errCode string) {
	writeJSON(w, code, protocol.ErrorBody{Code: errCode})
}

// readJSON decodes a size-limited, strict JSON body.
func readJSON(w http.ResponseWriter, r *http.Request, max int64, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, max)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "bad_request")
		return false
	}
	return true
}

// EnrollRequest is what the installer sends with the one-time token.
type EnrollRequest struct {
	Token       string `json:"token"` // one-time token or install key
	StationID   string `json:"station_id"`
	DisplayName string `json:"display_name,omitempty"` // for a station created by an install key
	CSRPEM      string `json:"csr_pem"`
}

// EnrollHandler handles POST /api/v1/enroll (FR-I2).
func EnrollHandler(id *identity.Identity, lim *Limiter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			fail(w, http.StatusMethodNotAllowed, "method")
			return
		}
		if !lim.Allow("enroll:" + ip(r)) {
			fail(w, http.StatusTooManyRequests, "rate_limited")
			return
		}
		var req EnrollRequest
		if !readJSON(w, r, 16<<10, &req) {
			return
		}
		e, err := id.Enroll(r.Context(), req.Token, req.StationID, clip(req.DisplayName, 60), []byte(req.CSRPEM), ip(r))
		if errors.Is(err, store.ErrBadToken) {
			fail(w, http.StatusForbidden, "bad_token")
			return
		}
		if err != nil {
			fail(w, http.StatusBadRequest, "enroll_failed")
			return
		}
		writeJSON(w, http.StatusOK, e)
	}
}

// StationRoutes registers the station-facing endpoints on mux.
func StationRoutes(mux *http.ServeMux, id *identity.Identity, ws http.HandlerFunc) {
	mux.Handle("POST /api/v1/enroll", EnrollHandler(id, NewLimiter(10, time.Minute)))
	mux.Handle("GET /api/v1/station/ws", ws)
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
}
