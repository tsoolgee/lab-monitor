//go:build windows

package proc

import (
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// A tracked tool and what it started end together when the maintenance ends.
func TestCloseSystemTools(t *testing.T) {
	// cmd starts a child (ping): both must end
	c := exec.Command("cmd.exe", "/c", "ping -n 60 127.0.0.1 >nul")
	if err := c.Start(); err != nil {
		t.Skip(err)
	}
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(c.Process.Pid))
	if err != nil {
		c.Process.Kill()
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if err := trackSystemTool(h); err != nil {
		c.Process.Kill()
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if n := CloseSystemTools(); n != 1 {
		t.Fatalf("closed %d", n)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		c.Process.Kill()
		t.Fatal("the tool is still running")
	}
	if CloseSystemTools() != 0 {
		t.Fatal("closed twice")
	}
}
