//go:build windows

package proc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The owner of a file this test creates is the user running it; Windows' own
// files belong to someone else (TrustedInstaller); short names become long ones.
func TestFileOwnerAndLongPath(t *testing.T) {
	f := filepath.Join(t.TempDir(), "x.exe")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	mine := fileOwner(f)
	if !strings.HasPrefix(mine, "S-1-5-") {
		t.Fatalf("owner of a new file: %q", mine)
	}
	if o := fileOwner(`C:\Windows\System32\notepad.exe`); o == "" || o == mine {
		t.Fatalf("notepad owner %q (mine %q)", o, mine)
	}
	if got := fileFacts(f, true); got.owner != mine || len(got.hash) != 64 {
		t.Fatalf("facts %+v", got)
	}
	if p := longPath(`C:\PROGRA~1`); !strings.EqualFold(p, `C:\Program Files`) {
		t.Logf("short names may be off on this disk: %q", p)
	}
}
