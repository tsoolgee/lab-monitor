package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"lab-monitor/internal/protocol"
	"lab-monitor/internal/service/screen"
)

// Screen captures frames and injects input in the user's session (T-15).
// The Windows host implements it with the screen-helper process.
type Screen interface {
	Frame(maxW, quality int) ([]byte, error)
	LockInput(seconds int) error // block the station's own mouse and keyboard (0 = unlock)
	Input(in screen.Input) error
}

type remoteSession struct {
	id     string
	level  string
	silent bool // the Shell does not show "someone is watching"
	label  string // shown next to the mouse while controlling
	cancel context.CancelFunc
}

// MaxRemote is the longest a remote session may run without being restarted.
const MaxRemote = 30 * time.Minute

func (s *Station) screenshot(commandID string) (bool, string) {
	if s.Screen == nil {
		return false, ErrNotImplemented.Error()
	}
	jpg, err := s.Screen.Frame(1280, 60)
	if err != nil {
		return false, "capture_failed"
	}
	s.mu.Lock()
	l := s.link
	s.mu.Unlock()
	if l == nil {
		return false, ErrOffline.Error()
	}
	l.send(protocol.MsgScreenshot, "", protocol.ScreenshotBody{CommandID: commandID, JPEG: jpg})
	return true, "sent"
}

func (s *Station) startRemote(p protocol.RemoteParams) (bool, string) {
	if s.Screen == nil {
		return false, ErrNotImplemented.Error()
	}
	if p.RemoteID == "" || (p.Level != "view" && p.Level != "control") {
		return false, "bad_params"
	}
	fps := p.FPS
	if fps <= 0 || fps > 20 {
		fps = 10
	}
	quality := p.Quality
	if quality <= 0 || quality > 90 {
		quality = 50
	}
	maxW := p.MaxW
	if maxW <= 0 || maxW > 1920 {
		maxW = 1280
	}
	s.stopRemote("")
	ctx, cancel := context.WithTimeout(context.Background(), MaxRemote)
	s.mu.Lock()
	s.remote = &remoteSession{id: p.RemoteID, level: p.Level, silent: p.Silent, label: p.Label, cancel: cancel}
	s.mu.Unlock()
	s.changed() // the Shell shows "someone is viewing this screen"
	go func() {
		defer s.stopRemote(p.RemoteID)
		t := time.NewTicker(time.Second / time.Duration(fps))
		defer t.Stop()
		var lastErr, lastSent time.Time
		var prev []byte
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			s.mu.Lock()
			l := s.link
			s.mu.Unlock()
			if l == nil {
				return
			}
			jpg, err := s.Screen.Frame(maxW, quality)
			if err != nil {
				if time.Since(lastErr) > 3*time.Second { // the viewer sees why the screen stays empty
					lastErr = time.Now()
					l.send(protocol.MsgRemoteFrame, "", protocol.RemoteFrameBody{RemoteID: p.RemoteID, Error: err.Error()})
				}
				continue
			}
			// an unchanged screen is not sent again (the same pixels give the same
			// JPEG), except a keep-alive every 2 seconds
			if bytes.Equal(jpg, prev) && time.Since(lastSent) < 2*time.Second {
				continue
			}
			prev, lastSent = jpg, time.Now()
			l.send(protocol.MsgRemoteFrame, "", protocol.RemoteFrameBody{RemoteID: p.RemoteID, JPEG: jpg})
		}
	}()
	return true, "started"
}

// stopRemote ends the session with this id ("" = any).
func (s *Station) stopRemote(id string) {
	s.mu.Lock()
	r := s.remote
	if r == nil || (id != "" && r.id != id) {
		s.mu.Unlock()
		return
	}
	s.remote = nil
	tied := s.inputLockRemote != "" && s.inputLockRemote == r.id
	if tied {
		s.inputLockRemote, s.inputLockUntil = "", 0
	}
	s.mu.Unlock()
	r.cancel()
	if tied && s.Screen != nil { // "locked while I control": the control ended, so did the lock
		s.Screen.LockInput(0)
	}
	s.changed()
}

var errNoRemote = errors.New("no remote session")

// remoteInput applies input only for the active control session started by a signed command.
func (s *Station) remoteInput(b protocol.RemoteInputBody) error {
	s.mu.Lock()
	r := s.remote
	s.mu.Unlock()
	if r == nil || r.id != b.RemoteID || r.level != "control" || s.Screen == nil {
		return errNoRemote
	}
	var in screen.Input
	if err := json.Unmarshal(b.Input, &in); err != nil || !in.Valid() {
		return errors.New("bad input")
	}
	return s.Screen.Input(in)
}

// periodicShots sends a screenshot every `every` while a user is in a session (feature "screenshots").
func (s *Station) periodicShots(ctx context.Context, every time.Duration) {
	if every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		sn := s.Snapshot()
		if sn.Session != nil && !sn.Session.Lobby && !sn.Maintenance {
			s.screenshot("")
		}
	}
}

// MaxInputLock is the longest lock of the station's mouse and keyboard.
const MaxInputLock = 4 * time.Hour

// lockInput: the administrator locks (minutes > 0) or frees (0) the station's
// own mouse and keyboard; remote control from the panel keeps working.
func (s *Station) lockInput(params json.RawMessage) (bool, string) {
	if s.Screen == nil {
		return false, ErrNotImplemented.Error()
	}
	var p struct {
		Minutes     int  `json:"minutes"`
		WhileRemote bool `json:"while_remote"` // until the live view (remote session) ends
	}
	if json.Unmarshal(params, &p) != nil || p.Minutes < 0 || time.Duration(p.Minutes)*time.Minute > MaxInputLock {
		return false, "bad_params"
	}
	remoteID := ""
	if p.WhileRemote {
		s.mu.Lock()
		if s.remote != nil {
			remoteID = s.remote.id
		}
		s.mu.Unlock()
		if remoteID == "" {
			return false, "no_remote"
		}
		p.Minutes = int(MaxInputLock / time.Minute) // a safety end, in case the session never ends
	}
	if err := s.Screen.LockInput(p.Minutes * 60); err != nil {
		return false, "lock_failed"
	}
	s.mu.Lock()
	if p.Minutes == 0 {
		s.inputLockUntil, s.inputLockRemote = 0, ""
	} else {
		s.inputLockUntil = s.Now().Add(time.Duration(p.Minutes) * time.Minute).Unix()
		s.inputLockRemote = remoteID
	}
	s.mu.Unlock()
	s.changed()
	if p.Minutes == 0 {
		return true, "unlocked"
	}
	return true, "locked"
}
