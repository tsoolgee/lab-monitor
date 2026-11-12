//go:build windows

package proc

import (
	"os"
	"strings"
	"testing"
)

// Read-only: lists processes and finds ourselves with a path and owner
// (the list gives full names: C:\Users\RUNNER~1 becomes C:\Users\runneradmin).
func TestListFindsSelf(t *testing.T) {
	ps, err := List(false)
	if err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	for _, p := range ps {
		if p.PID == uint32(os.Getpid()) {
			if !strings.EqualFold(p.Path, longPath(exe)) || !strings.HasPrefix(p.UserSID, "S-1-5-") {
				t.Fatalf("%+v", p)
			}
			return
		}
	}
	t.Fatal("self not listed")
}
