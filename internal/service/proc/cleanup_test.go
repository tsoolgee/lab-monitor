package proc

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCleanProfile(t *testing.T) {
	root := t.TempDir()
	prof := filepath.Join(root, "kiosk")
	for _, f := range []string{`Desktop\a.txt`, `Downloads\sub\b.exe`, `AppData\Local\Google\Chrome\User Data\Default\Cookies`, `AppData\Roaming\keep.cfg`} {
		p := filepath.Join(prof, f)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("x"), 0o644)
	}
	n, err := CleanProfile(prof, root)
	if err != nil || n != 3 {
		t.Fatalf("%d %v", n, err)
	}
	for _, gone := range []string{`Desktop\a.txt`, `Downloads\sub`, `AppData\Local\Google\Chrome\User Data\Default`} {
		if _, err := os.Stat(filepath.Join(prof, gone)); !os.IsNotExist(err) {
			t.Errorf("%s survived", gone)
		}
	}
	if _, err := os.Stat(filepath.Join(prof, `Desktop`)); err != nil {
		t.Error("the folder itself must stay")
	}
	if _, err := os.Stat(filepath.Join(prof, `AppData\Roaming\keep.cfg`)); err != nil {
		t.Error("files outside the list must stay")
	}
	for _, bad := range []string{root, filepath.Dir(root), filepath.Join(prof, "Desktop"), `C:\Windows`} {
		if _, err := CleanProfile(bad, root); err == nil {
			t.Errorf("cleaned %s", bad)
		}
	}
}
