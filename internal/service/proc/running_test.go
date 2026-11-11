package proc

import "testing"

func TestRunTracker(t *testing.T) {
	var r RunTracker
	word := `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`
	chrome := `C:\Program Files\Google\Chrome\Application\chrome.exe`
	if c := r.Update([]string{word, chrome, chrome}, 100); len(c) != 2 || !c[0].Started || !c[1].Started {
		t.Fatalf("two programs started: %+v", c)
	}
	if c := r.Update([]string{word, chrome}, 110); len(c) != 0 {
		t.Fatalf("nothing changed: %+v", c)
	}
	c := r.Update([]string{chrome}, 160)
	if len(c) != 1 || c[0].Started || c[0].Name != "WINWORD" || c[0].Seconds != 60 {
		t.Fatalf("Word closed after 60 s: %+v", c)
	}
	if IsProgram(`C:\Windows\System32\RuntimeBroker.exe`, "") || IsProgram(`C:\Program Files\TSOOL GEE\Kiosk\kiosk-shell.exe`, `C:\Program Files\TSOOL GEE\Kiosk`) || !IsProgram(word, `C:\Program Files\TSOOL GEE\Kiosk`) {
		t.Fatal("IsProgram")
	}
}
