package core

import (
	"errors"
	"testing"
	"time"

	"lab-monitor/internal/matcher"
	"lab-monitor/internal/service/pipe"
	"lab-monitor/internal/service/screen"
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

// Locking the station's mouse and keyboard: shown to the kiosk screen until the end, freed with 0.
func TestLockInputCommand(t *testing.T) {
	st := &Station{Now: time.Now}
	st.Screen = lockScreen{}
	if ok, _ := st.lockInput([]byte(`{"minutes":30}`)); !ok {
		t.Fatal("lock failed")
	}
	st.mu.Lock()
	sn := st.snapshotLocked()
	st.mu.Unlock()
	if sn.InputLocked < time.Now().Add(29*time.Minute).Unix() {
		t.Fatalf("locked until %d", sn.InputLocked)
	}
	st.lockInput([]byte(`{"minutes":0}`))
	st.mu.Lock()
	sn = st.snapshotLocked()
	st.mu.Unlock()
	if sn.InputLocked != 0 {
		t.Fatal("must be free")
	}
	if ok, _ := st.lockInput([]byte(`{"minutes":-1}`)); ok {
		t.Fatal("negative minutes accepted")
	}
	if ok, _ := st.lockInput([]byte(`{"minutes":999}`)); ok {
		t.Fatal("more than 4 hours accepted")
	}
}

type lockScreen struct{}

func (lockScreen) Frame(int, int) ([]byte, error) { return nil, nil }
func (lockScreen) LockInput(int) error            { return nil }
func (lockScreen) Input(screen.Input) error       { return nil }

// "Locked while I control": ends together with the live view; needs one to be open.
func TestLockInputWhileRemote(t *testing.T) {
	st := &Station{Now: time.Now}
	st.Screen = lockScreen{}
	if ok, res := st.lockInput([]byte(`{"while_remote":true}`)); ok || res != "no_remote" {
		t.Fatalf("without a live view: %v %s", ok, res)
	}
	st.remote = &remoteSession{id: "r1", level: "control", cancel: func() {}}
	if ok, _ := st.lockInput([]byte(`{"while_remote":true}`)); !ok {
		t.Fatal("lock failed")
	}
	st.mu.Lock()
	sn := st.snapshotLocked()
	st.mu.Unlock()
	if sn.InputLocked == 0 || !sn.InputLockRemote {
		t.Fatalf("must be locked for the live view: %+v", sn.InputLocked)
	}
	st.stopRemote("r1")
	st.mu.Lock()
	sn = st.snapshotLocked()
	st.mu.Unlock()
	if sn.InputLocked != 0 {
		t.Fatal("the live view ended: the lock must end too")
	}
}
