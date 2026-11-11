package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ListDir answers the panel's folder picker (file browser settings): the
// names of the folders and files in one folder, or the drives when path is
// empty. Names only — no content is ever read. The answer must fit in a
// command result (4000 bytes), so long folders are cut and marked "more".
type DirListing struct {
	Path  string   `json:"path"`
	Dirs  []string `json:"dirs"`
	Files []string `json:"files"`
	More  bool     `json:"more,omitempty"`
	Error string   `json:"error,omitempty"`
}

const maxListing = 3900

func listDir(params json.RawMessage) (bool, string) {
	var p struct {
		Path string `json:"path"`
	}
	if json.Unmarshal(params, &p) != nil {
		return false, "bad_params"
	}
	out := DirListing{Path: p.Path, Dirs: []string{}, Files: []string{}}
	if strings.TrimSpace(p.Path) == "" {
		for c := 'C'; c <= 'Z'; c++ {
			d := string(c) + `:\`
			if _, err := os.Stat(d); err == nil {
				out.Dirs = append(out.Dirs, d)
			}
		}
		b, _ := json.Marshal(out)
		return true, string(b)
	}
	clean := filepath.Clean(p.Path)
	if !filepath.IsAbs(clean) {
		return false, "bad_path"
	}
	out.Path = clean
	ents, err := os.ReadDir(clean)
	if err != nil {
		out.Error = err.Error()
		b, _ := json.Marshal(out)
		return true, string(b)
	}
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() {
			out.Dirs = append(out.Dirs, n)
		} else {
			out.Files = append(out.Files, n)
		}
	}
	sort.Slice(out.Dirs, func(i, j int) bool { return strings.ToLower(out.Dirs[i]) < strings.ToLower(out.Dirs[j]) })
	sort.Slice(out.Files, func(i, j int) bool { return strings.ToLower(out.Files[i]) < strings.ToLower(out.Files[j]) })
	b, _ := json.Marshal(out)
	for len(b) > maxListing { // files go first, folders matter more for picking
		out.More = true
		switch {
		case len(out.Files) > 0:
			out.Files = out.Files[:len(out.Files)*3/4]
		case len(out.Dirs) > 1:
			out.Dirs = out.Dirs[:len(out.Dirs)*3/4]
		default:
			out.Dirs = nil
		}
		b, _ = json.Marshal(out)
	}
	return true, string(b)
}
