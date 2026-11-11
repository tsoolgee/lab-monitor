package core

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
)

// F8 must work even when this service is down: the kiosk screen then checks
// the password itself, against a copy of the exit passwords' argon2id hashes
// (never the passwords) that the service keeps in a folder the screen can
// read. Both passwords count (the server's and the station's own); an empty
// list = exit disabled.

// ExitCacheDir is readable by users, writable only by SYSTEM and administrators.
func ExitCacheDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "TSOOL GEE", "Kiosk Exit")
}

// SyncExitCache writes exit-cache.json when the passwords changed. Returns true when written.
func (s *Station) SyncExitCache(dir string, protect func(dir string)) (bool, error) {
	s.mu.Lock()
	server, local := s.exitLocked()
	s.mu.Unlock()
	hashes := []string{}
	if server != nil && server.Hash != "" {
		hashes = append(hashes, server.Hash)
	}
	if local != nil && local.Hash != "" {
		hashes = append(hashes, local.Hash)
	}
	want, _ := json.Marshal(map[string]any{"hashes": hashes})
	file := filepath.Join(dir, "exit-cache.json")
	if cur, err := os.ReadFile(file); err == nil && bytes.Equal(cur, want) {
		return false, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false, err
	}
	if protect != nil {
		protect(dir)
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, want, 0o644); err != nil {
		return false, err
	}
	os.Remove(file)
	return true, os.Rename(tmp, file)
}
