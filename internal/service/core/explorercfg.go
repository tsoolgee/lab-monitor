package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
)

// The kiosk edition of the file browser (explorer/) reads its settings from
// %ProgramData%\TSOOL GEE\Kiosk Explorer\config.json. They are set in the
// management panel and come with the signed policy; the service writes the
// file only when the panel's settings change, so a local change made by an
// administrator at the station (tray menu -> explorer settings) stays until the
// panel changes them again.

// ExplorerConfigDir is the folder of the browser's settings (users may only read it).
func ExplorerConfigDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "TSOOL GEE", "Kiosk Explorer")
}

// ExplorerDefault is written when the panel has no settings yet: the browser
// shows the user's documents (always added by the browser itself) and USB drives.
var ExplorerDefault = []byte(`{"WindowTitle":"סייר הקבצים","AllowDeviceDelete":true}`)

// SyncExplorerConfig writes the browser's settings if the panel's version
// changed since the last write (or the file is missing). Returns true when written.
func (s *Station) SyncExplorerConfig(dir string, protect func(dir string)) (bool, error) {
	p := s.Policy()
	want := ExplorerDefault
	if p != nil && len(p.Explorer) > 0 && !bytes.Equal(bytes.TrimSpace(p.Explorer), []byte("null")) {
		want = p.Explorer
	}
	sum := sha256.Sum256(want)
	tag := hex.EncodeToString(sum[:])
	file := filepath.Join(dir, "config.json")
	last, _ := os.ReadFile(s.files.path("explorer-config.sha256"))
	if _, err := os.Stat(file); err == nil && string(last) == tag {
		return false, nil
	}
	if !json.Valid(want) {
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
	if err := os.Rename(tmp, file); err != nil {
		return false, err
	}
	return true, s.files.writeAtomic("explorer-config.sha256", []byte(tag))
}
