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
	// Debug: proxy settings only in the kiosk user's hive (see UserProxyRegistry)
	Debug bool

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
	rules, err := KioskRules(g.SID)
	if err != nil {
		g.Log.Printf("netguard: %v", err)
		return false, false
	}
	vctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	res, err := powershell(vctx, VerifyScript(rules))
	firewallOK = err == nil && res == "ok"
	if !firewallOK {
		g.Log.Printf("netguard: firewall check %q (%v) - re-applying", res, err)
		if out, err := powershell(vctx, ApplyScript(rules)); err != nil || !strings.HasSuffix(out, "ok") {
			g.Log.Printf("netguard: apply failed: %q %v", out, err)
		}
	}
	reg := ProxyRegistry(g.ProxyAddr)
	hiveLoaded := true
	if g.Debug {
		reg = UserProxyRegistry(g.SID, g.ProxyAddr)
		// the kiosk user's hive exists only while that user is logged on
		if k, err := registry.OpenKey(registry.USERS, g.SID, registry.QUERY_VALUE); err != nil {
			hiveLoaded = false
		} else {
			k.Close()
		}
	}
	proxyOK = !hiveLoaded || checkRegistry(reg)
	if !proxyOK {
		if err := setRegistry(reg); err != nil {
			g.Log.Printf("netguard: proxy settings: %v", err)
		}
	}
	g.mu.Lock()
	g.firewallOK, g.proxyOK, g.checked = firewallOK, proxyOK, true
	g.mu.Unlock()
	return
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

// Run checks every interval until ctx ends.
func (g *Guard) Run(ctx context.Context, every time.Duration) {
	g.Ensure(ctx)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.Ensure(ctx)
		}
	}
}
