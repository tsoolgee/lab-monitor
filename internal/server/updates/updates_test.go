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
	"path/filepath"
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
	if !TryStart("0.0.2") || TryStart("0.0.2") {
		t.Fatal("only one download at a time")
	}
	m, err := s.Download(context.Background(), c, "0.0.2")
	if pr := CurrentProgress(); !pr.Running || pr.Stage != "verify" || pr.Done <= 0 {
		t.Fatalf("progress during the download: %+v", pr)
	}
	Finish(err)
	if err != nil || len(m.Files) != 2 {
		t.Fatalf("%+v %v", m, err)
	}
	if pr := CurrentProgress(); pr.Running || pr.Stage != "done" || !TryStart("x") {
		t.Fatalf("progress after: %+v", pr)
	}
	Finish(nil)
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

func TestVersionsAndAuto(t *testing.T) {
	for _, c := range []struct {
		a, b string
		cmp  int
		ok   bool
	}{{"0.0.10", "0.0.9", 1, true}, {"1.0.0", "0.9.9", 1, true}, {"0.0.4", "0.0.4", 0, true}, {"v0.0.3", "0.0.4", -1, true}, {"dev", "0.0.4", 0, false}, {"0.0.0-dev.5", "0.0.4", 0, false}, {"0.0.10-debug", "0.0.10", 0, true}, {"0.0.6-debug", "0.0.10", -1, true}} {
		if cmp, ok := CompareVersions(c.a, c.b); cmp != c.cmp || ok != c.ok {
			t.Errorf("%s vs %s: %d %v", c.a, c.b, cmp, ok)
		}
	}
	files := map[string][]byte{"kiosk-service.exe": []byte("MZsvc")}
	gh := fakeGitHub(t, pkg(t, "0.0.2", files, false))
	defer gh.Close()
	c := &Client{Repo: "o/r", Token: "tok", BaseURL: gh.URL}
	s := Store{Dir: t.TempDir()}
	v, err := s.CheckAndDownload(context.Background(), c)
	if err != nil || v != "0.0.2" || s.Latest() != "0.0.2" {
		t.Fatalf("auto download: %q %v", v, err)
	}
	if v, _ := s.CheckAndDownload(context.Background(), c); v != "" {
		t.Fatal("downloaded the same version twice")
	}
	// self-update at start: only when newer, and only once per version
	if v, exe := s.SelfUpdateDue("0.0.1"); v != "0.0.2" || exe == "" {
		t.Fatalf("due: %q %q", v, exe)
	}
	if v, _ := s.SelfUpdateDue("0.0.2"); v != "" {
		t.Fatal("same version")
	}
	if v, _ := s.SelfUpdateDue("dev"); v != "" {
		t.Fatal("dev build must not self-update")
	}
	s.MarkSelfUpdateTried("0.0.2")
	if v, _ := s.SelfUpdateDue("0.0.1"); v != "" {
		t.Fatal("restart loop: tried again")
	}
}

// A downloaded version can be removed; anything else is refused.
func TestRemoveVersion(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	for _, v := range []string{"0.0.9", "0.0.10"} {
		os.MkdirAll(filepath.Join(s.Dir, v), 0o700)
		os.WriteFile(filepath.Join(s.Dir, v, "manifest.json"), []byte(`{"version":"`+v+`"}`), 0o600)
	}
	if got := s.Versions(); len(got) != 2 || got[0] != "0.0.9" || got[1] != "0.0.10" {
		t.Fatalf("numeric order: %v", got)
	}
	if err := s.Remove("0.0.9"); err != nil {
		t.Fatal(err)
	}
	if got := s.Versions(); len(got) != 1 || got[0] != "0.0.10" {
		t.Fatalf("after remove: %v", got)
	}
	if s.Remove("../x") == nil || s.Remove("0.0.9") == nil {
		t.Fatal("bad or missing version must be refused")
	}
}

// A release whose station software has its own (older) number: downloaded,
// served to stations by that number, and it is the newest station version.
func TestSeparateStationVersion(t *testing.T) {
	files := map[string][]byte{"kiosk-service.exe": []byte("MZsvc")}
	station := pkg(t, "0.0.5", files, false)
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/releases":
			fmt.Fprint(w, `[{"tag_name":"v0.0.9","published_at":"x","assets":[{"id":7,"name":"kiosk-station-update-0.0.5.zip"},{"id":8,"name":"kiosk-server.exe"}]}]`)
		case "/repos/o/r/releases/assets/7":
			w.Write(station)
		case "/repos/o/r/releases/assets/8":
			w.Write([]byte("MZserver"))
		default:
			w.WriteHeader(404)
		}
	}))
	defer gh.Close()
	c := &Client{Repo: "o/r", Token: "tok", BaseURL: gh.URL}
	rels, err := c.Releases(context.Background())
	if err != nil || len(rels) != 1 || rels[0].Version != "0.0.9" || rels[0].StationVersion != "0.0.5" {
		t.Fatalf("releases: %+v %v", rels, err)
	}
	s := Store{Dir: t.TempDir()}
	m, err := s.Download(context.Background(), c, "0.0.9")
	if err != nil || m.Version != "0.0.5" {
		t.Fatalf("download: %+v %v", m, err)
	}
	if p, err := s.FilePath("0.0.5", "kiosk-service.exe"); err != nil || filepath.Base(filepath.Dir(p)) != "0.0.9" {
		t.Fatalf("a station asks by its own number: %q %v", p, err)
	}
	if sv, rel := s.StationLatest(); sv != "0.0.5" || rel != "0.0.9" {
		t.Fatalf("latest station: %s in %s", sv, rel)
	}
	if s.ServerExe("0.0.9") == "" {
		t.Fatal("the server file of the release")
	}
}

// A folder named like a station version may hold another station package:
// the files come from the release whose package is that version.
func TestFilePathByPackageVersion(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	mk := func(release, station, content string) {
		d := filepath.Join(s.Dir, release)
		os.MkdirAll(d, 0o700)
		os.WriteFile(filepath.Join(d, "kiosk-service.exe"), []byte(content), 0o600)
		os.WriteFile(filepath.Join(d, "manifest.json"), []byte(`{"version":"`+station+`","files":{"kiosk-service.exe":"x"}}`), 0o600)
	}
	mk("0.0.25", "0.0.24", "old") // a server-only release
	mk("0.0.27", "0.0.25", "new")
	p, err := s.FilePath("0.0.25", "kiosk-service.exe")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "new" {
		t.Fatalf("served %s: %q", p, b)
	}
	if _, err := s.FilePath("0.0.26", "kiosk-service.exe"); err == nil {
		t.Fatal("no package with that version")
	}
}
