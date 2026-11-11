package core

import (
	"testing"

	"lab-monitor/internal/matcher"
)

func TestExplorerFlags(t *testing.T) {
	desk := matcher.AppRule{Kind: matcher.KindPath, Value: `C:\Windows\explorer.exe`, System: true}
	fe := matcher.AppRule{Kind: matcher.KindPath, Value: `c:\windows\EXPLORER.EXE`}
	word := matcher.AppRule{Kind: matcher.KindPath, Value: `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`}
	fake := matcher.AppRule{Kind: matcher.KindPath, Value: `C:\Program Files\x\explorer.exe`, System: true}
	cases := []struct {
		rules    []matcher.AppRule
		desk, fe bool
	}{
		{nil, false, false},
		{[]matcher.AppRule{word}, false, false},
		{[]matcher.AppRule{desk, word}, true, false},
		{[]matcher.AppRule{desk, fe}, true, true},
		{[]matcher.AppRule{fe}, false, true},
		{[]matcher.AppRule{fake}, false, false}, // only the real Windows explorer
	}
	for i, c := range cases {
		if d, f := explorerFlags(c.rules); d != c.desk || f != c.fe {
			t.Errorf("case %d: got %v %v", i, d, f)
		}
	}
}

func TestAutostarterLimits(t *testing.T) {
	var a Autostarter
	running := map[string]bool{`C:\Program Files\Helper\helper.exe`: true}
	paths := []string{`C:\Program Files\Helper\helper.exe`, `C:\Program Files\Tray\tray.exe`}
	isRunning := func(p string) bool { return running[p] }
	now := int64(1000)
	for i := 0; i < 10; i++ {
		got := a.Due(paths, isRunning, now)
		if i < MaxAutostarts && (len(got) != 1 || got[0] != paths[1]) {
			t.Fatalf("round %d: %v", i, got)
		}
		if i >= MaxAutostarts && len(got) != 0 {
			t.Fatalf("round %d: should give up for a while: %v", i, got)
		}
		now += 10
	}
	if got := a.Due(paths, isRunning, now+AutostartWindow); len(got) != 1 {
		t.Fatalf("after the window it tries again: %v", got)
	}
}
