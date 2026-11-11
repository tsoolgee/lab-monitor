package proc

import (
	"path/filepath"
	"sort"
	"strings"
)

// RunTracker notices when a program of the kiosk user starts and when its last
// window/process closes, for the station's activity log. One program = one
// exe path (Chrome's many processes count once). Windows' own helpers
// (C:\Windows\...) and the kiosk tools are not programs.
type RunTracker struct {
	since map[string]int64 // lower-case path -> start time
	names map[string]string
}

// RunChange is one start or end.
type RunChange struct {
	Path    string
	Name    string
	Started bool
	Seconds int64 // for an end: how long it ran
}

// IsProgram: a user-facing program (not an OS helper, not our own tools).
func IsProgram(path, installDir string) bool {
	p := strings.ToLower(path)
	if p == "" || strings.HasPrefix(p, `c:\windows\`) {
		return false
	}
	if installDir != "" && strings.HasPrefix(p, strings.ToLower(strings.TrimRight(installDir, `\/`))+`\`) {
		return false
	}
	return true
}

// Update takes the paths running now and returns what started and ended.
func (r *RunTracker) Update(paths []string, now int64) []RunChange {
	if r.since == nil {
		r.since, r.names = map[string]int64{}, map[string]string{}
	}
	cur := map[string]string{}
	for _, p := range paths {
		cur[strings.ToLower(p)] = p
	}
	var out []RunChange
	for k, p := range cur {
		if _, ok := r.since[k]; !ok {
			r.since[k], r.names[k] = now, p
			out = append(out, RunChange{Path: p, Name: strings.TrimSuffix(filepath.Base(p), filepath.Ext(p)), Started: true})
		}
	}
	for k, t := range r.since {
		if _, ok := cur[k]; !ok {
			p := r.names[k]
			out = append(out, RunChange{Path: p, Name: strings.TrimSuffix(filepath.Base(p), filepath.Ext(p)), Seconds: now - t})
			delete(r.since, k)
			delete(r.names, k)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
