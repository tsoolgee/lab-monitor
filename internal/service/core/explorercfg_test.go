package core

import (
	"os"
	"path/filepath"
	"testing"
)

// The browser's settings are written once per panel version: a local change
// stays until the panel's settings change; a missing file is written again.
func TestSyncExplorerConfig(t *testing.T) {
	st := &Station{files: Files{Dir: t.TempDir()}} // no policy yet: the default settings
	dir := t.TempDir()
	file := filepath.Join(dir, "config.json")
	if wrote, err := st.SyncExplorerConfig(dir, nil); err != nil || !wrote {
		t.Fatalf("first write: %v %v", wrote, err)
	}
	if b, _ := os.ReadFile(file); string(b) != string(ExplorerDefault) {
		t.Fatalf("default: %s", b)
	}
	os.WriteFile(file, []byte(`{"WindowTitle":"local"}`), 0o644) // an admin's local change
	if wrote, _ := st.SyncExplorerConfig(dir, nil); wrote {
		t.Fatal("local change overwritten without a panel change")
	}
	os.Remove(file)
	if wrote, _ := st.SyncExplorerConfig(dir, nil); !wrote {
		t.Fatal("missing file not written again")
	}
}
