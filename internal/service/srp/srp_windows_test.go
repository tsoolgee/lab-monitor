//go:build windows

package srp

import (
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Writes into a test key under the current user (NOT the real policy path,
// so nothing is refused on this computer): rules, idempotence, removal.
func TestApplyRemove(t *testing.T) {
	tok := windows.GetCurrentProcessToken()
	u, err := tok.GetTokenUser()
	if err != nil {
		t.Skip(err)
	}
	root := u.User.Sid.String() + `\Software\KioskSrpTest`
	k, _, err := registry.CreateKey(registry.USERS, root, registry.ALL_ACCESS)
	if err != nil {
		t.Skip(err)
	}
	k.Close()
	defer deleteTree(registry.USERS, root)

	rules := Rules(nil)
	if wrote, err := Apply(root, rules); err != nil || !wrote {
		t.Fatalf("apply: %v %v", wrote, err)
	}
	if wrote, _ := Apply(root, rules); wrote {
		t.Fatal("the same rules were written again")
	}
	ci, err := registry.OpenKey(registry.USERS, root+`\`+Key+`\CodeIdentifiers`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	lvl, _, _ := ci.GetIntegerValue("DefaultLevel")
	types, _, _ := ci.GetStringsValue("ExecutableTypes")
	ci.Close()
	if lvl != Disallowed || len(types) != len(ExecutableTypes) {
		t.Fatalf("level %d types %d", lvl, len(types))
	}
	r := rules[0]
	rk, err := registry.OpenKey(registry.USERS, root+`\`+Key+`\CodeIdentifiers\`+map[int]string{Disallowed: "0", Unrestricted: "262144"}[r.Level]+`\Paths\`+r.ID(), registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	p, _, _ := rk.GetStringValue("ItemData")
	rk.Close()
	if p != r.Path {
		t.Fatalf("path %q", p)
	}
	if had, err := Remove(root); err != nil || !had {
		t.Fatalf("remove: %v %v", had, err)
	}
	if _, err := registry.OpenKey(registry.USERS, root+`\`+Key, registry.QUERY_VALUE); err == nil {
		t.Fatal("still there")
	}
	if had, _ := Remove(root); had {
		t.Fatal("removed twice")
	}
}
