//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const firewallRule = "Kiosk Server 8443"

// installService registers this exe as the KioskServer Windows service:
// automatic start at boot (no user logon needed), runs as LocalSystem,
// restarts on failure, and opens the listen port in Windows Firewall
// (private/domain networks only). args are passed to the service (e.g. -data, -listen).
func installService(args []string, port string) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("run as administrator")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.Abs(exe)
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		s.Control(svc.Stop)
		time.Sleep(2 * time.Second)
		s.Delete()
		s.Close()
		time.Sleep(time.Second)
	}
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName: "Kiosk Server",
		Description: "Computer room management server (admin panel + stations)",
		StartType:   mgr.StartAutomatic,
	}, args...)
	if err != nil {
		return err
	}
	defer s.Close()
	s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, 86400)
	netsh("advfirewall", "firewall", "delete", "rule", "name="+firewallRule)
	if err := netsh("advfirewall", "firewall", "add", "rule", "name="+firewallRule, "dir=in", "action=allow",
		"protocol=TCP", "localport="+port, "profile=domain,private"); err != nil {
		fmt.Fprintln(os.Stderr, "warning: firewall rule:", err)
	}
	return s.Start()
}

func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("service not installed: %w", err)
	}
	defer s.Close()
	s.Control(svc.Stop)
	time.Sleep(2 * time.Second)
	netsh("advfirewall", "firewall", "delete", "rule", "name="+firewallRule)
	return s.Delete()
}

func netsh(args ...string) error {
	c := exec.Command("netsh.exe", args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return c.Run()
}
