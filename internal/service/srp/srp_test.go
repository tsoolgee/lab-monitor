package srp

import (
	"strings"
	"testing"

	"lab-monitor/internal/matcher"
)

func TestRules(t *testing.T) {
	rs := Rules([]matcher.AppRule{
		{Kind: matcher.KindPath, Value: `D:\Apps\Tool\tool.exe`},
		{Kind: matcher.KindPath, Value: `C:\Users\Public\x.exe`}, // writable: never allowed
		{Kind: matcher.KindHash, Value: "ab"},
	})
	has := func(level int, path string) bool {
		for _, r := range rs {
			if r.Level == level && strings.EqualFold(r.Path, path) {
				return true
			}
		}
		return false
	}
	if !has(Unrestricted, `C:\Windows`) || !has(Unrestricted, `D:\Apps\Tool\tool.exe`) {
		t.Fatalf("allow rules %v", rs)
	}
	if has(Unrestricted, `C:\Users\Public\x.exe`) {
		t.Fatal("a writable place was allowed")
	}
	if !has(Disallowed, `c:\windows\system32\spool\drivers\color`) {
		t.Fatal("the writable folder inside System32 must be refused")
	}
	ids := map[string]bool{}
	for _, r := range rs {
		if ids[r.ID()] {
			t.Fatal("duplicate id")
		}
		ids[r.ID()] = true
	}
	if Rules(nil)[0].ID() != Rules(nil)[0].ID() {
		t.Fatal("ids must be stable")
	}
	for _, x := range ExecutableTypes {
		if x == "LNK" || x == "URL" || x == "MDB" {
			t.Fatalf("%s must not be a program type (shortcuts / databases would stop opening)", x)
		}
	}
}
