package userlock

import (
	"strings"
	"testing"
)

func TestValues(t *testing.T) {
	al := AutologonValues("kiosk")
	got := map[string]string{}
	for _, v := range al {
		if v.Str != nil {
			got[v.Name] = *v.Str
		}
		if strings.EqualFold(v.Name, "DefaultPassword") {
			t.Fatal("the password must never be a registry value")
		}
	}
	if got["AutoAdminLogon"] != "1" || got["DefaultUserName"] != "kiosk" || got["DefaultDomainName"] != "." {
		t.Fatalf("%v", got)
	}
	uv := UserValues(`C:\Program Files\TSOOL GEE\Kiosk\kiosk-shell.exe`)
	names := map[string]bool{}
	for _, v := range uv {
		names[v.Name] = true
		if v.Name == "Shell" && !strings.HasSuffix(*v.Str, "kiosk-shell.exe") {
			t.Fatal("shell path")
		}
	}
	for _, n := range []string{"Shell", "DisableTaskMgr", "DisableLockWorkstation", "NoRun", "NoWinKeys", "DisableCMD"} {
		if !names[n] {
			t.Errorf("missing %s", n)
		}
	}
}

func TestBootHardeningDefinitions(t *testing.T) {
	joined := ""
	for _, c := range BootCommands {
		joined += strings.Join(c, " ") + "\n"
	}
	for _, want := range []string{"reagentc.exe /disable", "recoveryenabled No", "displaybootmenu No", "advancedoptions false"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(joined, "Legacy") {
		t.Error("Legacy boot menu would bring back F8 safe mode")
	}
	v := IFEOValues()
	if len(v) != len(BlockedAtLogon) || !strings.HasSuffix(v[0].Key, `\utilman.exe`) || v[0].Name != "Debugger" {
		t.Fatalf("%+v", v[0])
	}
}
