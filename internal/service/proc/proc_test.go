package proc

import (
	"testing"

	"lab-monitor/internal/matcher"
)

const kiosk = "S-1-5-21-1-2-3-1001"

func TestScan(t *testing.T) {
	procs := []Proc{
		{PID: 1, UserSID: "S-1-5-18", Path: `C:\Windows\System32\csrss.exe`},               // SYSTEM: never touched
		{PID: 2, UserSID: kiosk, Path: `C:\Windows\System32\RuntimeBroker.exe`},            // OS helper: allowed
		{PID: 3, UserSID: kiosk, Path: `C:\Windows\System32\cmd.exe`},                      // LOLBin: killed
		{PID: 4, UserSID: kiosk, Path: `C:\Program Files\Mozilla Firefox\firefox.exe`},     // in policy
		{PID: 5, UserSID: kiosk, Path: `C:\Program Files\Games\game.exe`},                  // not in policy
		{PID: 6, UserSID: kiosk, Path: `C:\Users\kiosk\Downloads\tool.exe`},                // user-writable
		{PID: 7, UserSID: kiosk, Path: `C:\Program Files\TSOOL GEE\Kiosk\kiosk-shell.exe`}, // our Shell
	}
	prof := matcher.AppProfile{EnforceBlock: true, Apps: []matcher.AppRule{{Kind: matcher.KindPath, Value: `c:\program files\mozilla firefox\firefox.exe`}}}
	got := map[uint32]string{}
	for _, v := range Scan(ScanInput{Procs: procs, KioskSID: kiosk, Profile: prof, InstallDir: `C:\Program Files\TSOOL GEE\Kiosk`}) {
		got[v.Proc.PID] = v.Reason
	}
	want := map[uint32]string{3: "always_block", 5: "default_deny", 6: "blocked_location"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for pid, r := range want {
		if got[pid] != r {
			t.Errorf("pid %d: %q want %q", pid, got[pid], r)
		}
	}
	// audit-only profile still kills shells and user-writable executables
	prof.EnforceBlock = false
	got = map[uint32]string{}
	for _, v := range Scan(ScanInput{Procs: procs, KioskSID: kiosk, Profile: prof}) {
		got[v.Proc.PID] = v.Reason
	}
	if _, ok := got[5]; ok || got[3] == "" || got[6] == "" {
		t.Fatalf("audit-only: %v", got)
	}
	if len(Scan(ScanInput{Procs: procs, KioskSID: kiosk, Profile: prof, Paused: true})) != 0 {
		t.Fatal("paused must not kill")
	}
}

func TestWatchdog(t *testing.T) {
	var w WatchdogState
	now := int64(1000)
	var acts []string
	for i := 0; i < 4; i++ {
		acts = append(acts, w.Decide(now+int64(i)))
	}
	if acts[0] != ActRestart || acts[2] != ActRestart || acts[3] != ActReboot {
		t.Fatalf("%v", acts)
	}
	// after reboots: three more crash cycles -> quarantine, never an endless reboot loop
	for i := 0; i < 2; i++ {
		for j := 0; j < 3; j++ {
			w.Decide(now + 10)
		}
		if a := w.Decide(now + 10); a != ActReboot {
			t.Fatalf("cycle %d: %s", i, a)
		}
	}
	for j := 0; j < 3; j++ {
		w.Decide(now + 20)
	}
	if a := w.Decide(now + 20); a != ActQuarantine {
		t.Fatalf("want quarantine, got %s", a)
	}
	// an hour later the counters have expired
	if a := w.Decide(now + 3*3600); a != ActRestart {
		t.Fatalf("after an hour: %s", a)
	}
}

// Notepad, Calculator, Settings... sit in System32 (allowed for OS helpers) but
// open only when the catalog allows them.
func TestUserFacingSystemApps(t *testing.T) {
	procs := []Proc{
		{PID: 1, UserSID: kiosk, Path: `C:\Windows\System32\notepad.exe`},
		{PID: 2, UserSID: kiosk, Path: `C:\Windows\System32\calc.exe`},
		{PID: 3, UserSID: kiosk, Path: `C:\Windows\ImmersiveControlPanel\SystemSettings.exe`},
		{PID: 4, UserSID: kiosk, Path: `C:\Windows\System32\RuntimeBroker.exe`},
		{PID: 5, UserSID: "S-1-5-18", Path: `C:\Windows\System32\notepad.exe`},
	}
	prof := matcher.AppProfile{EnforceBlock: true, Apps: []matcher.AppRule{{Kind: matcher.KindPath, Value: `C:\Windows\System32\calc.exe`}}}
	got := map[uint32]bool{}
	for _, v := range Scan(ScanInput{Procs: procs, KioskSID: kiosk, Profile: prof}) {
		got[v.Proc.PID] = true
	}
	if !got[1] || got[2] || !got[3] || got[4] || got[5] {
		t.Fatalf("killed %v: want notepad + settings only", got)
	}
	// audit mode (enforcement off) never kills
	prof.EnforceBlock = false
	if v := Scan(ScanInput{Procs: procs, KioskSID: kiosk, Profile: prof}); len(v) != 0 {
		t.Fatalf("audit mode killed %d", len(v))
	}
}

func TestStoreAppAllowed(t *testing.T) {
	prof := matcher.AppProfile{EnforceBlock: true, Apps: []matcher.AppRule{{Kind: matcher.KindPath, Value: `C:\Windows\System32\notepad.exe`}}}
	store := `C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2410.21.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe`
	if v := Scan(ScanInput{Procs: []Proc{{PID: 1, UserSID: kiosk, Path: store}}, KioskSID: kiosk, Profile: prof}); len(v) != 0 {
		t.Fatalf("Windows 11 Notepad killed although the catalog allows Notepad: %+v", v)
	}
	if v := Scan(ScanInput{Procs: []Proc{{PID: 1, UserSID: kiosk, Path: store}}, KioskSID: kiosk, Profile: matcher.AppProfile{EnforceBlock: true}}); len(v) != 1 {
		t.Fatal("Notepad without a catalog entry must be closed")
	}
}

// A file the kiosk user created is never allowed, even inside an allowed folder
// (a writable folder in System32) or with an allowed name.
func TestScanUserOwnedFile(t *testing.T) {
	kiosk := "S-1-5-21-1-2-3-1001"
	in := ScanInput{KioskSID: kiosk, Profile: matcher.AppProfile{EnforceBlock: true, Apps: []matcher.AppRule{
		{Kind: matcher.KindPath, Value: `C:\Program Files\App\`}}}, Procs: []Proc{
		{PID: 1, UserSID: kiosk, Path: `C:\Windows\System32\x.exe`, Owner: kiosk},
		{PID: 2, UserSID: kiosk, Path: `C:\Program Files\App\app.exe`, Owner: kiosk},
		{PID: 3, UserSID: kiosk, Path: `C:\Windows\System32\RuntimeBroker.exe`, Owner: "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"},
		{PID: 4, UserSID: kiosk, Path: `C:\Program Files\App\app2.exe`, Owner: ""},
	}}
	got := map[uint32]string{}
	for _, v := range Scan(in) {
		got[v.Proc.PID] = v.Reason
	}
	if got[1] != "user_file" || got[2] != "user_file" {
		t.Fatalf("user files: %v", got)
	}
	if _, bad := got[3]; bad {
		t.Fatal("Windows' own file was blocked")
	}
	if _, bad := got[4]; bad {
		t.Fatal("unknown owner: the path rules decide (allowed here)")
	}
}

// The user's own copy of a program approved by hash runs; any other file of theirs does not.
func TestScanUserFileApprovedByHash(t *testing.T) {
	kiosk := "S-1-5-21-1-2-3-1001"
	in := ScanInput{KioskSID: kiosk, Profile: matcher.AppProfile{EnforceBlock: true, Apps: []matcher.AppRule{
		{Kind: matcher.KindHash, Value: "ab12"}}}, Procs: []Proc{
		{PID: 1, UserSID: kiosk, Path: `C:\Windows\System32\spool\drivers\color\ok.exe`, Owner: kiosk, SHA256: "AB12"},
		{PID: 2, UserSID: kiosk, Path: `C:\Windows\System32\spool\drivers\color\bad.exe`, Owner: kiosk, SHA256: "ffff"},
	}}
	got := map[uint32]string{}
	for _, v := range Scan(in) {
		got[v.Proc.PID] = v.Reason
	}
	if _, bad := got[1]; bad {
		t.Fatalf("approved by hash was blocked: %v", got)
	}
	if got[2] != "user_file" {
		t.Fatalf("not approved: %v", got)
	}
}
