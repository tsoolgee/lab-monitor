//go:build windows

package pipe

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

type infoBackend struct {
	fake
	seen chan ClientInfo
}

func (b *infoBackend) Launch(id string, c ClientInfo) error { b.seen <- c; return nil }

// A real named pipe on this machine: the server learns the client's image from the OS.
func TestRealPipe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	exe, _ := os.Executable()
	b := &infoBackend{seen: make(chan ClientInfo, 1)}
	tu, _ := windows.GetCurrentProcessToken().GetTokenUser()
	// the DACL admits only SYSTEM, Administrators and the kiosk user: play the kiosk user
	l := &Listener{KioskSID: tu.User.Sid.String(), Backend: b, ShellPath: exe, Policy: Policy{RequireShellImage: true}}
	go l.Serve(ctx)
	var f *os.File
	var err error
	for i := 0; i < 50; i++ {
		if f, err = os.OpenFile(Name, os.O_RDWR, 0); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r := bufio.NewReader(f)
	f.Write([]byte(`{"id":1,"method":"launch","params":{"app":"x"}}` + "\n"))
	line, err := r.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var resp Response
	json.Unmarshal(line, &resp)
	if resp.Error != "" {
		t.Fatalf("this test binary is the configured Shell, launch must pass: %s", line)
	}
	c := <-b.seen
	if !c.Shell || !strings.EqualFold(c.Image, exe) || c.PID != uint32(os.Getpid()) {
		t.Fatalf("client info %+v", c)
	}
}
