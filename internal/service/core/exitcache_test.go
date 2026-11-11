package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/passwd"
)

// The copy for F8-without-the-service holds both passwords' hashes, and is
// rewritten only when they change.
func TestSyncExitCache(t *testing.T) {
	dir := t.TempDir()
	if d := os.Getenv("EXIT_CACHE_OUT"); d != "" { // cross-check with the kiosk screen's code
		dir = d
	}
	h, _ := passwd.Hash("secret12", passwd.Params{MemoryKiB: 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32})
	st := &Station{Now: time.Now}
	st.p.PendingExit = &protocol.ExitPassword{Hash: h, SetAt: 1}
	if w, err := st.SyncExitCache(dir, nil); err != nil || !w {
		t.Fatalf("first write: %v %v", w, err)
	}
	if w, _ := st.SyncExitCache(dir, nil); w {
		t.Fatal("unchanged must not be rewritten")
	}
	var c struct{ Hashes []string }
	b, _ := os.ReadFile(filepath.Join(dir, "exit-cache.json"))
	if json.Unmarshal(b, &c) != nil || len(c.Hashes) != 1 || c.Hashes[0] != h {
		t.Fatalf("cache: %s", b)
	}
}
