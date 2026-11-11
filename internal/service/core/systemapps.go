package core

import (
	"os"
	"path/filepath"
	"strings"

	"lab-monitor/internal/matcher"
)

// System programs (catalog kind "system"): allowed, never in the user's menu,
// started by the station itself. explorer.exe as a system program is the
// desktop; explorer.exe as a regular program means File Explorer is allowed.

// ExplorerPath is the Windows shell executable.
func ExplorerPath() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "explorer.exe")
}

func isExplorer(p string) bool {
	if !strings.EqualFold(filepath.Base(p), "explorer.exe") {
		return false
	}
	d := filepath.Clean(filepath.Dir(p))
	return strings.EqualFold(d, filepath.Clean(filepath.Dir(ExplorerPath()))) || strings.EqualFold(d, `C:\Windows`)
}

// explorerFlags: desktop = explorer is a system program; fileExplorer = also a regular one.
func explorerFlags(rules []matcher.AppRule) (desktop, fileExplorer bool) {
	for _, r := range rules {
		if r.Kind != matcher.KindPath || !isExplorer(r.Value) {
			continue
		}
		if r.System {
			desktop = true
		} else {
			fileExplorer = true
		}
	}
	return
}

// SystemRules: the system programs of the current policy (nil when there is none).
func (s *Station) SystemRules() []matcher.AppRule {
	p := s.Policy()
	if p == nil {
		return nil
	}
	var out []matcher.AppRule
	for _, r := range p.Apps.Apps {
		if r.System {
			out = append(out, r)
		}
	}
	return out
}

// AutostartPaths: system programs the service keeps running in the kiosk
// session (installed ones only). explorer is not here: the Shell starts the
// desktop itself, because only it can tell a desktop from a folder window.
func (s *Station) AutostartPaths() []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range s.SystemRules() {
		if r.Kind != matcher.KindPath || isExplorer(r.Value) || !strings.HasSuffix(strings.ToLower(r.Value), ".exe") {
			continue
		}
		k := strings.ToLower(r.Value)
		if seen[k] || !s.installed(r.Value) {
			continue
		}
		seen[k] = true
		out = append(out, r.Value)
	}
	return out
}

func (s *Station) installed(path string) bool {
	if s.AppInstalled == nil {
		return true
	}
	return s.AppInstalled(path)
}

// FileInstalled is the production AppInstalled.
func FileInstalled(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir()
}

// Autostarter rate-limits automatic starts: at most MaxAutostarts per path in
// AutostartWindow, so a program that keeps crashing doesn't flash forever.
type Autostarter struct {
	starts map[string][]int64
}

const (
	MaxAutostarts   = 3
	AutostartWindow = 600 // seconds
)

// Due returns the paths to start now: not running and under the limit. It records the starts.
func (a *Autostarter) Due(paths []string, running func(string) bool, now int64) []string {
	if a.starts == nil {
		a.starts = map[string][]int64{}
	}
	var out []string
	for _, p := range paths {
		if running(p) {
			continue
		}
		k := strings.ToLower(p)
		var recent []int64
		for _, t := range a.starts[k] {
			if now-t < AutostartWindow {
				recent = append(recent, t)
			}
		}
		if len(recent) >= MaxAutostarts {
			a.starts[k] = recent
			continue
		}
		a.starts[k] = append(recent, now)
		out = append(out, p)
	}
	return out
}
