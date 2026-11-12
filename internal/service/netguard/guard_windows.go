//go:build windows

package netguard

import (
	"bytes"
	"context"
	"fmt"
	"lab-monitor/internal/service/winsys"
	"log"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Guard keeps the firewall rules and proxy settings in place (SEC-N9).
// Run it only inside the station service (never on a developer machine).
type Guard struct {
	SID       string
	ProxyAddr string
	Log       *log.Logger
	// Debug: a development station (the proxy is per kiosk user anyway)
	Debug bool
	// OnTamper: our firewall rules or proxy settings were found changed (then restored)
	OnTamper func(kind, detail string)

	mu         sync.Mutex
	firewallOK bool
	proxyOK    bool
	checked    bool // the first check finished (before that the status is unknown, not "failed")
}

// LookupUserSID resolves a local account name to its SID.
func LookupUserSID(name string) (string, error) {
	sid, _, _, err := windows.LookupSID("", name)
	if err != nil {
		return "", err
	}
	return sid.String(), nil
}

func powershell(ctx context.Context, script string) (string, error) {
	cmd := exec.CommandContext(ctx, winsys.Tool(`WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	var out bytes.Buffer
	cmd.Stdout = &out // stderr carries CLIXML progress noise; only stdout matters
	err := cmd.Run()
	return strings.TrimSpace(out.String()), err
}

// regRoot splits "HKLM\..." / "HKU\..." into the root key and the sub path.
func regRoot(path string) (registry.Key, string) {
	if p, ok := strings.CutPrefix(path, `HKU\`); ok {
		return registry.USERS, p
	}
	return registry.LOCAL_MACHINE, strings.TrimPrefix(path, `HKLM\`)
}

// views: HKLM is written in both registry views — 64-bit and 32-bit programs
// (browsers) each read their own; HKU has one.
func views(root registry.Key) []uint32 {
	if root == registry.LOCAL_MACHINE {
		return []uint32{winsys.HKLM, winsys.Also32}
	}
	return []uint32{0}
}

func setRegistry(values map[string]any) error {
	for k, v := range values {
		path, name, _ := strings.Cut(k, "|")
		root, path := regRoot(path)
		for _, view := range views(root) {
			key, _, err := registry.CreateKey(root, path, registry.SET_VALUE|registry.QUERY_VALUE|view)
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			switch x := v.(type) {
			case uint32:
				err = key.SetDWordValue(name, x)
			case string:
				err = key.SetStringValue(name, x)
			}
			key.Close()
			if err != nil {
				return fmt.Errorf("%s\\%s: %w", path, name, err)
			}
		}
	}
	return nil
}

// cleanLegacy removes, once, what older versions set for the whole computer
// (only values that still hold exactly what we set).
func (g *Guard) cleanLegacy() {
	for k, v := range LegacyMachineRegistry(g.ProxyAddr) {
		if !checkRegistry(map[string]any{k: v}) {
			continue
		}
		path, name, _ := strings.Cut(k, "|")
		root, path := regRoot(path)
		for _, view := range views(root) {
			if key, err := registry.OpenKey(root, path, registry.SET_VALUE|view); err == nil {
				key.DeleteValue(name)
				key.Close()
			}
		}
		g.Log.Printf("netguard: removed the old computer-wide setting %s", name)
	}
}

func checkRegistry(values map[string]any) bool {
	for k, v := range values {
		path, name, _ := strings.Cut(k, "|")
		root, path := regRoot(path)
		for _, view := range views(root) {
			key, err := registry.OpenKey(root, path, registry.QUERY_VALUE|view)
			if err != nil {
				return false
			}
			ok := true
			switch x := v.(type) {
			case uint32:
				got, _, err := key.GetIntegerValue(name)
				ok = err == nil && uint32(got) == x
			case string:
				got, _, err := key.GetStringValue(name)
				ok = err == nil && got == x
			}
			key.Close()
			if !ok {
				return false
			}
		}
	}
	return true
}

// Ensure verifies everything and repairs what was changed. Returns what it found.
func (g *Guard) Ensure(ctx context.Context) (firewallOK, proxyOK bool) {
	firewallOK = g.ensureFirewall(ctx)
	proxyOK = g.ensureProxy()
	g.mu.Lock()
	g.checked = true
	g.mu.Unlock()
	return
}

// tampered: after the first check, anything we find changed was changed by
// someone (the kiosk user, a program): a critical alert, then it is restored.
func (g *Guard) tampered(kind, detail string) {
	g.mu.Lock()
	first := !g.checked
	g.mu.Unlock()
	if first || g.OnTamper == nil {
		return // the first check sets things up: not tampering
	}
	g.OnTamper(kind, detail)
}

func (g *Guard) ensureFirewall(ctx context.Context) bool {
	rules, err := KioskRules(g.SID)
	if err != nil {
		g.Log.Printf("netguard: %v", err)
		return false
	}
	vctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	res, err := powershell(vctx, VerifyScript(rules))
	ok := err == nil && res == "ok"
	if !ok {
		g.Log.Printf("netguard: firewall check %q (%v) - re-applying", res, err)
		if err == nil { // the check ran and found a change (not a slow PowerShell)
			g.tampered("firewall_tampered", res)
		}
		if out, err := powershell(vctx, ApplyScript(rules)); err != nil || !strings.HasSuffix(out, "ok") {
			g.Log.Printf("netguard: apply failed: %q %v", out, err)
		}
	}
	g.mu.Lock()
	g.firewallOK = ok
	g.mu.Unlock()
	return ok
}

func (g *Guard) ensureProxy() bool {
	reg := ProxyRegistry(g.SID, g.ProxyAddr)
	// the kiosk user's hive exists only while that user is logged on (the values
	// stay in it, so they are already there at the next logon)
	k, err := registry.OpenKey(registry.USERS, g.SID, registry.QUERY_VALUE)
	if err != nil {
		g.mu.Lock()
		g.proxyOK = true
		g.mu.Unlock()
		return true
	}
	k.Close()
	ok := true
	changed := ""
	for k, v := range reg {
		if !checkRegistry(map[string]any{k: v}) {
			ok = false
			_, name, _ := strings.Cut(k, "|")
			changed = name
			break
		}
	}
	if !ok {
		g.tampered("proxy_tampered", changed)
		if err := setRegistry(reg); err != nil {
			g.Log.Printf("netguard: proxy settings: %v", err)
		} else if checkRegistry(reg) {
			ok = true // restored at once
			g.Log.Printf("netguard: proxy setting %s was changed - restored", changed)
		}
	}
	g.mu.Lock()
	g.proxyOK = ok
	g.mu.Unlock()
	return ok
}

// Status is the result of the last check (for the heartbeat's integrity block).
// Checked: the first check (seconds after the service starts) has finished.
func (g *Guard) Checked() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.checked
}

func (g *Guard) Status() (firewallOK, proxyOK bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.firewallOK, g.proxyOK
}

// Run checks until ctx ends: the proxy settings (cheap, registry) every 5
// seconds, the firewall (PowerShell) every interval.
func (g *Guard) Run(ctx context.Context, every time.Duration) {
	g.cleanLegacy()
	g.Ensure(ctx)
	fw := time.NewTicker(every)
	defer fw.Stop()
	px := time.NewTicker(5 * time.Second)
	defer px.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-px.C:
			g.ensureProxy()
		case <-fw.C:
			g.ensureFirewall(ctx)
		}
	}
}
