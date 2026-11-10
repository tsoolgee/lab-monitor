package updates

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func pkg(t *testing.T, version string, files map[string][]byte, lie bool) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	m := Manifest{Version: version, Files: map[string]string{}}
	for n, b := range files {
		m.Files[n] = sum(b)
		if lie {
			m.Files[n] = sum([]byte("other"))
		}
		w, _ := zw.Create(n)
		w.Write(b)
	}
	w, _ := zw.Create("manifest.json")
	json.NewEncoder(w).Encode(m)
	zw.Close()
	return buf.Bytes()
}

func fakeGitHub(t *testing.T, station []byte) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/repos/o/r/releases":
			fmt.Fprint(w, `[{"tag_name":"v0.0.2","published_at":"x","assets":[{"id":7,"name":"kiosk-station-update-0.0.2.zip"},{"id":8,"name":"kiosk-server.exe"}]},
			                {"tag_name":"v0.0.1","assets":[{"id":1,"name":"LabMonitorAgent.zip"}]}]`)
		case "/repos/o/r/releases/assets/7":
			w.Write(station)
		case "/repos/o/r/releases/assets/8":
			w.Write([]byte("MZserver"))
		default:
			w.WriteHeader(404)
		}
	}))
}

func TestDownloadVerifyAndServe(t *testing.T) {
	files := map[string][]byte{"kiosk-service.exe": []byte("MZsvc"), "kiosk-shell.exe": []byte("MZshell")}
	gh := fakeGitHub(t, pkg(t, "0.0.2", files, false))
	defer gh.Close()
	c := &Client{Repo: "o/r", Token: "tok", BaseURL: gh.URL}
	rels, err := c.Releases(context.Background())
	if err != nil || len(rels) != 1 || rels[0].Version != "0.0.2" || !rels[0].HasServer {
		t.Fatalf("releases (the old agent release must be ignored): %+v %v", rels, err)
	}
	s := Store{Dir: t.TempDir()}
	m, err := s.Download(context.Background(), c, "0.0.2")
	if err != nil || len(m.Files) != 2 {
		t.Fatalf("%+v %v", m, err)
	}
	p, err := s.FilePath("0.0.2", "kiosk-service.exe")
	if b, _ := os.ReadFile(p); err != nil || string(b) != "MZsvc" {
		t.Fatal("file")
	}
	for _, bad := range []string{"../manifest.json", "manifest.json", "other.exe", `..\x.exe`} {
		if _, err := s.FilePath("0.0.2", bad); err == nil {
			t.Errorf("served %q", bad)
		}
	}
	if _, err := s.FilePath("../../x", "kiosk-service.exe"); err == nil {
		t.Error("bad version accepted")
	}
	if s.ServerExe("0.0.2") == "" || len(s.Versions()) != 1 {
		t.Fatal("server exe / versions")
	}
	if _, err := (&Client{Repo: "o/r", Token: "", BaseURL: gh.URL}).Releases(context.Background()); err == nil {
		t.Fatal("no token must fail")
	}
}

func TestTamperedPackageRejected(t *testing.T) {
	gh := fakeGitHub(t, pkg(t, "0.0.2", map[string][]byte{"kiosk-service.exe": []byte("MZ")}, true))
	defer gh.Close()
	s := Store{Dir: t.TempDir()}
	if _, err := s.Download(context.Background(), &Client{Repo: "o/r", Token: "tok", BaseURL: gh.URL}, "0.0.2"); err == nil {
		t.Fatal("hash mismatch accepted")
	}
	if len(s.Versions()) != 0 {
		t.Fatal("bad package stored")
	}
}
