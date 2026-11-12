//go:build windows

package office

import (
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// In a test key under the current user (not the real policy path).
func TestSet(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Skip(err)
	}
	root := u.User.Sid.String() + `\Software\KioskOfficeTest`
	k, _, err := registry.CreateKey(registry.USERS, root, registry.ALL_ACCESS)
	if err != nil {
		t.Skip(err)
	}
	k.Close()
	defer deleteTree(registry.USERS, root)
	if ch, err := Set(root, false); err != nil || !ch {
		t.Fatalf("off: %v %v", ch, err)
	}
	if ch, _ := Set(root, false); ch {
		t.Fatal("written twice")
	}
	w, err := registry.OpenKey(registry.USERS, root+`\`+Root+`\16.0\word\security`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	v, _, _ := w.GetIntegerValue("vbawarnings")
	w.Close()
	if v != 4 {
		t.Fatalf("vbawarnings %d", v)
	}
	if ch, err := Set(root, true); err != nil || !ch {
		t.Fatalf("on: %v %v", ch, err)
	}
	if _, err := registry.OpenKey(registry.USERS, root+`\`+Root, registry.QUERY_VALUE); err == nil {
		t.Fatal("still there")
	}
}
