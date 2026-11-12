//go:build windows

package main

import (
	"context"
	"io"
	"log"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/svc"

	"lab-monitor/internal/service/core"
)

const serviceName = "KioskService"

func isService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type handler struct{ files core.Files }

func (h handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	os.MkdirAll(filepath.Join(h.files.Dir, "logs"), 0o700)
	logPath := filepath.Join(h.files.Dir, "logs", "service.log")
	if fi, err := os.Stat(logPath); err == nil && fi.Size() > 10<<20 { // keep it readable from the panel
		os.Remove(logPath + ".1")
		os.Rename(logPath, logPath+".1")
	}
	lf, _ := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	var w io.Writer = io.Discard
	if lf != nil {
		w = lf
		defer lf.Close()
		os.Stderr = lf // the screen helper's errors (it writes to our stderr) land in the log too
	}
	lg := log.New(w, "", log.LstdFlags)
	exe, _ := os.Executable()
	if rolled, err := core.CheckUpdateTrial(h.files, filepath.Dir(exe)); err != nil {
		lg.Printf("update trial: %v", err)
	} else if rolled {
		lg.Printf("new version never connected: rolled back to the previous files")
		return true, 3 // the service manager restarts the old exe
	}
	st, err := open(h.files.Dir, lg)
	if st != nil {
		st.InstallDir = filepath.Dir(exe)
	}
	if err != nil {
		// not enrolled or broken identity: stay running but do nothing, so the
		// recovery settings don't loop; the installer/enroll fixes it
		lg.Printf("cannot start: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if st != nil {
			cfg, _ := h.files.LoadConfig()
			if err := startEnforcement(ctx, st, cfg, true); err != nil {
				lg.Printf("enforcement: %v", err) // the heartbeat reports firewall/proxy as failed
			}
			if err := startHost(ctx, st, cfg); err != nil {
				lg.Printf("host: %v", err)
			}
			st.Run(ctx)
		} else {
			<-ctx.Done()
		}
	}()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range req {
		switch c.Cmd {
		case svc.Interrogate:
			status <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending}
			cancel()
			<-done
			return false, 0
		}
	}
	return false, 0
}

func runService(f core.Files) error { return svc.Run(serviceName, handler{f}) }
