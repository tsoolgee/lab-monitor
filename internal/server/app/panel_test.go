package app

import (
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

// After an update the browser and Cloudflare must load the new panel files.
func TestPanelHandlerNoStaleFiles(t *testing.T) {
	panel := fstest.MapFS{
		"index.html": {Data: []byte(`<link rel="stylesheet" href="app.css"><script src="app.js" defer></script><a href="https://x/y.js">x</a>`)},
		"app.js":     {Data: []byte(`1`)},
	}
	h := PanelHandler(panel, "0.0.17")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	body := rec.Body.String()
	if !strings.Contains(body, `href="app.css?v=0.0.17"`) || !strings.Contains(body, `src="app.js?v=0.0.17"`) || !strings.Contains(body, `href="https://x/y.js"`) {
		t.Fatalf("index: %s", body)
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") || rec.Header().Get("Cloudflare-CDN-Cache-Control") != "no-store" {
		t.Fatalf("headers: %v", rec.Header())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/app.js?v=0.0.17", nil))
	if rec.Body.String() != "1" || !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("app.js: %q %v", rec.Body.String(), rec.Header())
	}
}
