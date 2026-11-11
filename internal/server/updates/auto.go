package updates

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CompareVersions compares "1.2.3" style versions. ok=false when either is not
// a plain release version (dev builds are never auto-updated).
func CompareVersions(a, b string) (cmp int, ok bool) {
	pa, oka := parseVer(a)
	pb, okb := parseVer(b)
	if !oka || !okb {
		return 0, false
	}
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

func parseVer(v string) ([3]int, bool) {
	var out [3]int
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i > 0 { // 0.0.10-debug = 0.0.10; a CI dev build (0.0.0-dev.5) is not a release
		if strings.HasPrefix(v[i+1:], "dev") {
			return [3]int{}, false
		}
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// Latest returns the newest downloaded release version ("" if none).
func (s Store) Latest() string {
	best := ""
	for _, v := range s.Versions() {
		if c, ok := CompareVersions(v, best); best == "" || (ok && c > 0) {
			if _, ok := parseVer(v); ok {
				best = v
			}
		}
	}
	return best
}

// CheckAndDownload downloads the newest release if it is newer than what is
// already here. Returns the version downloaded ("" = nothing new).
func (s Store) CheckAndDownload(ctx context.Context, c *Client) (string, error) {
	rels, err := c.Releases(ctx)
	if err != nil {
		return "", err
	}
	newest := ""
	for _, r := range rels {
		if cmp, ok := CompareVersions(r.Version, newest); newest == "" || (ok && cmp > 0) {
			if _, ok := parseVer(r.Version); ok {
				newest = r.Version
			}
		}
	}
	if newest == "" {
		return "", nil
	}
	if cur := s.Latest(); cur != "" {
		if cmp, ok := CompareVersions(newest, cur); ok && cmp <= 0 {
			return "", nil
		}
	}
	if !TryStart(newest) { // a download from the panel is running
		return "", nil
	}
	_, err = s.Download(ctx, c, newest)
	Finish(err) // the panel shows the automatic download as well
	if err != nil {
		return "", err
	}
	return newest, nil
}

// SelfUpdateDue says whether the server should replace itself with the newest
// downloaded version now (at start). A marker stops a restart loop if the new
// exe still reports the old version.
func (s Store) SelfUpdateDue(running string) (version, exe string) {
	latest := s.Latest()
	if latest == "" {
		return "", ""
	}
	if cmp, ok := CompareVersions(latest, running); !ok || cmp <= 0 {
		return "", ""
	}
	if b, err := os.ReadFile(filepath.Join(s.Dir, "self-update-tried")); err == nil && strings.TrimSpace(string(b)) == latest {
		return "", "" // already tried this one once
	}
	exe = s.ServerExe(latest)
	if exe == "" {
		return "", ""
	}
	return latest, exe
}

// MarkSelfUpdateTried records the attempt (see SelfUpdateDue).
func (s Store) MarkSelfUpdateTried(version string) {
	os.MkdirAll(s.Dir, 0o700)
	os.WriteFile(filepath.Join(s.Dir, "self-update-tried"), []byte(version), 0o600)
}
