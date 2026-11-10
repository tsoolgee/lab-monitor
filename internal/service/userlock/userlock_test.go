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
