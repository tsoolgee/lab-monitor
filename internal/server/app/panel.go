package app

import (
	"io/fs"
	"net/http"
	"regexp"
	"strings"
	"sync"
)

// PanelHandler serves the admin panel so an update is never mixed with old
// files: nothing is stored by the browser or by Cloudflare (the tunnel caches
// .js/.css by default), and index.html asks for app.js?v=<version>, so even a
// cache that ignored the headers gets new addresses after every update.
func PanelHandler(panel fs.FS, version string) http.Handler {
	files := http.FileServerFS(panel)
	var once sync.Once
	var index []byte
	asset := regexp.MustCompile(`(src|href)="([\w-]+\.(?:js|css))"`)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
		w.Header().Set("CDN-Cache-Control", "no-store")
		w.Header().Set("Cloudflare-CDN-Cache-Control", "no-store")
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			once.Do(func() {
				b, err := fs.ReadFile(panel, "index.html")
				if err != nil {
					return
				}
				v := strings.NewReplacer(" ", "", "\"", "").Replace(version)
				index = asset.ReplaceAll(b, []byte(`$1="$2?v=`+v+`"`))
			})
			if index != nil {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Write(index)
				return
			}
		}
		files.ServeHTTP(w, r)
	})
}
