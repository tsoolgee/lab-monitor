// Package updates: only the local server talks to GitHub (spec FR-U1..U3).
//
// The server reads the repository's releases with a read-only token entered in
// the admin panel, downloads the station package
// (kiosk-station-update-<ver>.zip, which carries manifest.json with a SHA-256
// for every file), verifies it and keeps it under <data>\updates\<ver>\.
// Stations never reach GitHub: they get an UpdateAgent command signed by the
// server listing each file's SHA-256, and download the files from the server
// over their mTLS link.
package updates

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// DefaultRepo is where releases are published.
const DefaultRepo = "tsoolgee/lab-monitor"

// Asset name patterns inside a release.
const (
	StationPrefix = "kiosk-station-update-"
	ServerAsset   = "kiosk-server.exe"
)

// Manifest lists the files of a station package.
type Manifest struct {
	Version string            `json:"version"`
	Files   map[string]string `json:"files"` // file name -> sha256 hex
}

var (
	versionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$`)
	fileRe    = regexp.MustCompile(`^[A-Za-z0-9._-]+\.exe$`)
)

// ValidVersion guards every path built from a version string.
func ValidVersion(v string) bool { return versionRe.MatchString(v) }

// ValidFile guards file names from manifests and requests.
func ValidFile(n string) bool { return fileRe.MatchString(n) }

// Release is what the panel shows about one GitHub release.
type Release struct {
	Tag       string `json:"tag"`
	Version   string `json:"version"`
	Published string `json:"published"`
	HasServer bool   `json:"has_server"`
	// StationVersion: the station software in this release (its own number:
	// a release that changes only the server keeps it, and stations don't update)
	StationVersion string `json:"station_version"`
	stationID      int64
	serverID  int64
	size      int64 // both files, for the download's progress
}

// Client talks to GitHub.
type Client struct {
	Repo    string
	Token   string
	BaseURL string // https://api.github.com (tests replace it)
	HTTP    *http.Client
}

func (c *Client) req(ctx context.Context, url, accept string) (*http.Response, error) {
	if c.Token == "" {
		return nil, errors.New("no GitHub token configured")
	}
	r, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	r.Header.Set("Authorization", "Bearer "+c.Token)
	r.Header.Set("Accept", accept)
	r.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	cl := c.HTTP
	if cl == nil {
		cl = &http.Client{Timeout: 10 * time.Minute}
	}
	resp, err := cl.Do(r)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return nil, fmt.Errorf("github: %s", resp.Status)
	}
	return resp, nil
}

func (c *Client) base() string {
	if c.BaseURL != "" {
		return c.BaseURL
	}
	return "https://api.github.com"
}

// Releases lists releases that contain a station package, newest first.
func (c *Client) Releases(ctx context.Context) ([]Release, error) {
	resp, err := c.req(ctx, c.base()+"/repos/"+c.Repo+"/releases?per_page=20", "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var raw []struct {
		Tag       string `json:"tag_name"`
		Published string `json:"published_at"`
		Draft     bool   `json:"draft"`
		Assets    []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
			Size int64  `json:"size"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&raw); err != nil {
		return nil, err
	}
	var out []Release
	for _, r := range raw {
		if r.Draft {
			continue
		}
		rel := Release{Tag: r.Tag, Version: strings.TrimPrefix(r.Tag, "v"), Published: r.Published}
		for _, a := range r.Assets {
			switch {
			case strings.HasPrefix(a.Name, StationPrefix) && strings.HasSuffix(a.Name, ".zip"):
				rel.stationID = a.ID
				rel.StationVersion = strings.TrimSuffix(strings.TrimPrefix(a.Name, StationPrefix), ".zip")
				rel.size += a.Size
			case a.Name == ServerAsset:
				rel.serverID, rel.HasServer = a.ID, true
				rel.size += a.Size
			}
		}
		if rel.stationID != 0 && ValidVersion(rel.Version) {
			out = append(out, rel)
		}
	}
	noteRemote(out)
	return out, nil
}

func (c *Client) asset(ctx context.Context, id int64, max int64) ([]byte, error) {
	resp, err := c.req(ctx, fmt.Sprintf("%s/repos/%s/releases/assets/%d", c.base(), c.Repo, id), "application/octet-stream")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(counter{resp.Body}, max+1))
	if int64(len(b)) > max {
		return nil, errors.New("asset too large")
	}
	return b, err
}

// Store keeps downloaded packages under dir (<data>\updates).
type Store struct{ Dir string }

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// Download fetches a release's station package (and server exe), verifies and stores it.
func (s Store) Download(ctx context.Context, c *Client, version string) (Manifest, error) {
	rels, err := c.Releases(ctx)
	if err != nil {
		return Manifest{}, err
	}
	var rel *Release
	for i := range rels {
		if rels[i].Version == version {
			rel = &rels[i]
		}
	}
	if rel == nil {
		return Manifest{}, fmt.Errorf("release %s not found", version)
	}
	setProgress(func(p *Progress) {
		if p.Running && p.Version == version {
			p.Stage, p.Total, p.Done = "station", rel.size, 0
		}
	})
	zb, err := c.asset(ctx, rel.stationID, 300<<20)
	if err != nil {
		return Manifest{}, err
	}
	m, files, err := unpack(zb)
	if err != nil {
		return Manifest{}, err
	}
	want := rel.StationVersion
	if !ValidVersion(want) {
		want = version // older releases: one number for both
	}
	if m.Version != want {
		return Manifest{}, fmt.Errorf("package says version %s, release says %s", m.Version, want)
	}
	if rel.HasServer {
		setProgress(func(p *Progress) {
			if p.Running {
				p.Stage = "server"
			}
		})
		b, err := c.asset(ctx, rel.serverID, 200<<20)
		if err != nil {
			return Manifest{}, err
		}
		files["server/"+ServerAsset] = b
	}
	setProgress(func(p *Progress) {
		if p.Running {
			p.Stage = "verify"
		}
	})
	dir := filepath.Join(s.Dir, version)
	tmp := dir + ".tmp"
	os.RemoveAll(tmp)
	if err := os.MkdirAll(filepath.Join(tmp, "server"), 0o700); err != nil {
		return Manifest{}, err
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(tmp, filepath.FromSlash(name)), b, 0o600); err != nil {
			return Manifest{}, err
		}
	}
	mb, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(tmp, "manifest.json"), mb, 0o600); err != nil {
		return Manifest{}, err
	}
	os.RemoveAll(dir)
	return m, os.Rename(tmp, dir)
}

// unpack reads a station package and verifies every file against its manifest.
func unpack(zb []byte) (Manifest, map[string][]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(zb), int64(len(zb)))
	if err != nil {
		return Manifest{}, nil, err
	}
	files := map[string][]byte{}
	var m Manifest
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return m, nil, err
		}
		b, err := io.ReadAll(io.LimitReader(rc, 200<<20))
		rc.Close()
		if err != nil {
			return m, nil, err
		}
		name := filepath.Base(f.Name)
		if name == "manifest.json" {
			if err := json.Unmarshal(b, &m); err != nil {
				return m, nil, fmt.Errorf("manifest: %w", err)
			}
			continue
		}
		if !ValidFile(name) {
			continue
		}
		files[name] = b
	}
	if !ValidVersion(m.Version) || len(m.Files) == 0 {
		return m, nil, errors.New("package has no valid manifest")
	}
	for name, want := range m.Files {
		b, ok := files[name]
		if !ValidFile(name) || !ok || !strings.EqualFold(sum(b), want) {
			return m, nil, fmt.Errorf("file %s missing or hash mismatch", name)
		}
	}
	for name := range files {
		if _, ok := m.Files[name]; !ok {
			delete(files, name) // not listed = not shipped
		}
	}
	return m, files, nil
}

// Manifest of a downloaded version.
func (s Store) Manifest(version string) (Manifest, error) {
	var m Manifest
	if !ValidVersion(version) {
		return m, errors.New("bad version")
	}
	b, err := os.ReadFile(filepath.Join(s.Dir, version, "manifest.json"))
	if err != nil {
		return m, err
	}
	return m, json.Unmarshal(b, &m)
}

// Versions lists downloaded versions, newest name last.
func (s Store) Versions() []string {
	ents, _ := os.ReadDir(s.Dir)
	var out []string
	for _, e := range ents {
		if e.IsDir() && ValidVersion(e.Name()) {
			if _, err := os.Stat(filepath.Join(s.Dir, e.Name(), "manifest.json")); err == nil {
				out = append(out, e.Name())
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { // 0.0.9 before 0.0.10
		if c, ok := CompareVersions(out[i], out[j]); ok {
			return c < 0
		}
		return out[i] < out[j]
	})
	return out
}

// FilePath returns the path of a station file of a downloaded version, verified against the manifest.
func (s Store) FilePath(version, name string) (string, error) {
	// a station asks by its own version number: the release whose package IS
	// that version (a folder may carry another one: "0.0.25" can be a server
	// release whose station package is 0.0.24)
	dir := s.ReleaseForStation(version)
	if dir == "" {
		return "", errors.New("no package for this station version")
	}
	m, err := s.Manifest(dir)
	if err != nil {
		return "", err
	}
	if _, ok := m.Files[name]; !ok || !ValidFile(name) {
		return "", errors.New("not in manifest")
	}
	return filepath.Join(s.Dir, dir, name), nil
}

// ReleaseForStation: the newest downloaded release whose station package is
// stationVersion ("" if none).
func (s Store) ReleaseForStation(stationVersion string) string {
	best := ""
	for _, v := range s.Versions() {
		if m, err := s.Manifest(v); err == nil && m.Version == stationVersion {
			best = v // Versions() is oldest first: the last match is the newest
		}
	}
	return best
}

// StationLatest: the newest station software among the downloaded releases
// (its version and the release that carries it).
func (s Store) StationLatest() (stationVersion, release string) {
	for _, v := range s.Versions() {
		m, err := s.Manifest(v)
		if err != nil {
			continue
		}
		if c, ok := CompareVersions(m.Version, stationVersion); stationVersion == "" || (ok && c >= 0) {
			stationVersion, release = m.Version, v
		}
	}
	return stationVersion, release
}

// ServerExe returns the downloaded server executable of a version ("" if none).
// Remove deletes a downloaded version (cleanup of old ones in the panel).
func (s Store) Remove(version string) error {
	if !ValidVersion(version) {
		return errors.New("bad version")
	}
	dir := filepath.Join(s.Dir, version)
	if _, err := os.Stat(filepath.Join(dir, "manifest.json")); err != nil {
		return os.ErrNotExist
	}
	return os.RemoveAll(dir)
}

func (s Store) ServerExe(version string) string {
	if !ValidVersion(version) {
		return ""
	}
	p := filepath.Join(s.Dir, version, "server", ServerAsset)
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}
