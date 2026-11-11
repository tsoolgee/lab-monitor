package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestListDir(t *testing.T) {
	d := t.TempDir()
	os.Mkdir(filepath.Join(d, "מבחנים"), 0o755)
	os.WriteFile(filepath.Join(d, "a.docx"), []byte("x"), 0o644)
	ok, res := listDir(json.RawMessage(fmt.Sprintf(`{"path":%q}`, d)))
	var l DirListing
	if !ok || json.Unmarshal([]byte(res), &l) != nil || len(l.Dirs) != 1 || l.Dirs[0] != "מבחנים" || len(l.Files) != 1 {
		t.Fatalf("%v %s", ok, res)
	}
	for i := 0; i < 600; i++ { // too many names for one answer: cut, still valid JSON
		os.WriteFile(filepath.Join(d, fmt.Sprintf("קובץ ארוך מספר %04d.txt", i)), nil, 0o644)
	}
	ok, res = listDir(json.RawMessage(fmt.Sprintf(`{"path":%q}`, d)))
	if !ok || len(res) > maxListing || json.Unmarshal([]byte(res), &l) != nil || !l.More || len(l.Dirs) != 1 {
		t.Fatalf("long folder: %d bytes, more=%v dirs=%v", len(res), l.More, l.Dirs)
	}
	if ok, _ := listDir(json.RawMessage(`{"path":"relative\\x"}`)); ok {
		t.Fatal("a relative path is refused")
	}
}
