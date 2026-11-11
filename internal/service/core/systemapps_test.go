package core

import (
	"errors"
	"testing"
	"time"

	"lab-monitor/internal/matcher"
	"lab-monitor/internal/service/pipe"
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

// A chat reply while offline is an error; a quarantine reason is not a chat
// message; a new login starts without the previous messages.
func TestMessagesAndLockReason(t *testing.T) {
	st := &Station{Now: time.Now}
	st.message, st.messageID = "שלום", 1
	if err := (PipeBackend{S: st}).Reply("תודה"); !errors.Is(err, ErrOffline) {
		t.Fatalf("reply offline: %v", err)
	}
	st.mu.Lock()
	st.p.Locked, st.p.LockMessage = true, "העמדה בהסגר"
	sn := st.snapshotLocked()
	st.mu.Unlock()
	if sn.LockMessage != "העמדה בהסגר" || sn.Message != "שלום" {
		t.Fatalf("lock reason and chat must be separate: %+v", sn)
	}
}

// Leaving the kiosk without the password: only a logged-in kiosk admin.
func TestAdminExitNeedsKioskAdmin(t *testing.T) {
	st := &Station{Now: time.Now}
	if err := st.AdminExit(); !errors.Is(err, ErrNotKioskAdmin) {
		t.Fatalf("no session: %v", err)
	}
	st.p.Session = &Session{ID: "s", UserID: 1}
	if err := st.AdminExit(); !errors.Is(err, ErrNotKioskAdmin) {
		t.Fatalf("regular user: %v", err)
	}
}


func TestNewerVersion(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"0.0.18", "0.0.17", true}, {"0.0.17", "0.0.18", false}, {"0.0.18", "0.0.18", false}, {"0.0.10", "0.0.9", true}, {"0.0.18", "0.0.16-debug", true}, {"0.0.5", "dev", true}} {
		if got := newerVersion(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s: %v", c.a, c.b, got)
		}
	}
}

// The tray's management tools open only during maintenance, and only the fixed ones.
func TestAdminToolRules(t *testing.T) {
	st := &Station{Now: time.Now}
	var launched string
	st.LaunchElevated = func(exe, args string, session uint32) error { launched = exe + " " + args; return nil }
	b := PipeBackend{S: st}
	if err := b.AdminTool("cmd", pipe.ClientInfo{SessionID: 1}); err == nil {
		t.Fatal("unknown tool must be refused")
	}
	if err := b.AdminTool("local_admin", pipe.ClientInfo{SessionID: 1}); !errors.Is(err, ErrNotInMaintenance) || launched != "" {
		t.Fatalf("outside maintenance: %v %q", err, launched)
	}
}
