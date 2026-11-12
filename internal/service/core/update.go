package core

import (
	"strconv"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"lab-monitor/internal/protocol"
)

// Updates come only from the local server (FR-U1..U3): the signed UpdateAgent
// command lists every file's SHA-256; files are downloaded from the server over
// mTLS, verified, swapped in (the old ones kept as .old) and the service
// restarts. If the new version fails to connect to the server within
// MaxTrialStarts service starts, the old files are put back.

// MaxTrialStarts: starts without a successful connection before rolling back.
const MaxTrialStarts = 3

// AutoUpdateWindow: automatic updates are applied only this soon after the service started.
const AutoUpdateWindow = 10 * time.Minute

var updFileRe = regexp.MustCompile(`^[A-Za-z0-9._-]+\.exe$`)

type updateState struct {
	Version     string   `json:"version"`
	Files       []string `json:"files"`
	TrialStarts int      `json:"trial_starts"`
}

func sha256File(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Station) applyUpdate(p protocol.UpdateParams) (bool, string) {
	if s.InstallDir == "" {
		return false, ErrNotImplemented.Error()
	}
	if p.Version == "" || len(p.Files) == 0 {
		return false, "bad_params"
	}
	if p.Version == s.Version {
		return true, "already " + p.Version
	}
	if p.AtRestart {
		s.mu.Lock()
		busy := s.p.Session != nil
		s.mu.Unlock()
		if busy || s.Now().Sub(s.started) > AutoUpdateWindow {
			s.mu.Lock()
			cp := p
			s.p.DeferredUpdate = &cp // applied when the service starts next time
			s.saveLocked()
			s.mu.Unlock()
			return true, "deferred until restart"
		}
	}
	for name, h := range p.Files {
		if !updFileRe.MatchString(name) || len(h) != 64 {
			return false, "bad_params"
		}
	}
	// from here the station shows "updating" (no login); a failure gives it back
	s.setUpdating(true)
	restarting := false
	defer func() {
		if !restarting {
			s.setUpdating(false)
		}
	}()
	cl, err := s.dialer()
	if err != nil {
		return false, "no_identity"
	}
	stage := filepath.Join(s.InstallDir, ".update", p.Version)
	os.RemoveAll(stage)
	if err := os.MkdirAll(stage, 0o755); err != nil {
		return false, "stage_failed"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	for name, want := range p.Files {
		if _, skip := s.updateTarget(name, p.Files); skip {
			continue
		}
		url := fmt.Sprintf("https://%s/api/v1/station/update/%s/%s", s.cfg.serverName(), p.Version, name)
		req, _ := httpNewRequest(ctx, url)
		resp, err := cl.Do(req)
		if err != nil {
			return false, "download_failed"
		}
		dst := filepath.Join(stage, name)
		f, err := os.Create(dst)
		if err == nil {
			_, err = io.Copy(f, io.LimitReader(resp.Body, 300<<20))
			f.Close()
		}
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 {
			return false, "download_failed"
		}
		if got, _ := sha256File(dst); !strings.EqualFold(got, want) {
			os.RemoveAll(stage)
			s.event("security", "critical", map[string]any{"kind": "update_hash_mismatch", "file": name})
			return false, "hash_mismatch"
		}
	}
	// swap: current -> .old, staged -> current; undo everything on any failure
	var done []string // full paths
	undo := func() {
		for _, cur := range done {
			os.Remove(cur)
			os.Rename(cur+".old", cur)
		}
	}
	for name := range p.Files {
		cur, skip := s.updateTarget(name, p.Files)
		if skip {
			continue
		}
		os.Remove(cur + ".old")
		if _, err := os.Stat(cur); err == nil {
			if err := os.Rename(cur, cur+".old"); err != nil { // works for a running exe
				undo()
				return false, "swap_failed"
			}
		}
		if err := os.Rename(filepath.Join(stage, name), cur); err != nil {
			os.Rename(cur+".old", cur)
			undo()
			return false, "swap_failed"
		}
		done = append(done, cur)
	}
	os.RemoveAll(filepath.Join(s.InstallDir, ".update"))
	st := updateState{Version: p.Version, Files: done}
	if err := s.files.writeJSON("update.json", st); err != nil {
		undo()
		return false, "state_failed"
	}
	restarting = true // the "updating" screen stays until the new version runs
	go func() {
		time.Sleep(3 * time.Second) // let the ACK reach the server
		s.Restart()
	}()
	return true, "restarting into " + p.Version
}

// CheckUpdateTrial runs at service start: after an update, count starts and
// roll back to the .old files if the new version never managed to connect.
// Returns true when it rolled back (the caller should exit so the old exe starts).
func CheckUpdateTrial(f Files, installDir string) (rolledBack bool, err error) {
	var st updateState
	if err := f.readJSON("update.json", &st); err != nil {
		return false, nil
	}
	st.TrialStarts++
	if st.TrialStarts <= MaxTrialStarts {
		return false, f.writeJSON("update.json", st)
	}
	for _, n := range st.Files {
		cur := updatePath(installDir, n)
		if _, err := os.Stat(cur + ".old"); err != nil {
			continue
		}
		os.Remove(cur + ".bad")
		os.Rename(cur, cur+".bad")
		if err := os.Rename(cur+".old", cur); err != nil {
			return false, err
		}
	}
	os.Remove(filepath.Join(f.Dir, "update.json"))
	return true, nil
}

// newerVersion: a is a later release than b ("0.0.10" > "0.0.9"; a "-debug"
// suffix is ignored). Unknown forms (dev builds) count as newer, as before.
func newerVersion(a, b string) bool {
	pa, oka := parseVersion(a)
	pb, okb := parseVersion(b)
	if !oka || !okb {
		return true
	}
	for i := range pa {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

func parseVersion(v string) ([3]int, bool) {
	var out [3]int
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i > 0 {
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

// applyDeferredUpdate runs on connect: an update postponed to this restart is applied now.
func (s *Station) applyDeferredUpdate() {
	s.mu.Lock()
	p := s.p.DeferredUpdate
	if p != nil && (p.Version == s.Version || !newerVersion(p.Version, s.Version)) {
		s.p.DeferredUpdate = nil // already running it, or a newer version came meanwhile
		s.saveLocked()
		p = nil
	}
	s.mu.Unlock()
	if p == nil {
		return
	}
	ok, res := s.applyUpdate(*p)
	if res == "deferred until restart" {
		return // still busy (someone logged in): keep waiting
	}
	s.mu.Lock()
	s.p.DeferredUpdate = nil
	s.saveLocked()
	s.mu.Unlock()
	if !ok { // a successful update is not an alert; only a real failure is
		s.event("security", "warning", map[string]any{"kind": "deferred_update", "version": p.Version, "ok": ok, "result": res})
	}
}

// confirmUpdate is called after the first successful connection of a new version.
func (s *Station) confirmUpdate() {
	var st updateState
	if err := s.files.readJSON("update.json", &st); err != nil {
		return
	}
	for _, n := range st.Files {
		os.Remove(updatePath(s.InstallDir, n) + ".old")
	}
	os.Remove(filepath.Join(s.files.Dir, "update.json"))
	s.Log.Printf("update to %s confirmed", st.Version)
}

func httpNewRequest(ctx context.Context, url string) (*http.Request, error) {
	return http.NewRequestWithContext(ctx, "GET", url, nil)
}

// setUpdating shows (or ends) the "updating" screen on the station.
func (s *Station) setUpdating(on bool) {
	s.mu.Lock()
	s.updating = on
	s.mu.Unlock()
	s.changed()
}
