package hub

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/store"
)

// Screenshots and built-in remote control (T-15). Frames and screenshots come
// from the station over its mTLS link; the admin's browser watches through the
// admin API. Input from the browser is relayed only for a "control" session the
// server itself opened with a signed StartRemoteSession command.

const maxScreenshot = 4 << 20

// Remote is one live remote-control session.
type Remote struct {
	ID        string
	StationID string
	AdminID   int64
	Level     string // view | control
	Frames    chan []byte
	done      chan struct{}
	once      sync.Once

	mu      sync.Mutex
	last    []byte        // latest frame, for viewers without a WebSocket
	seq     int64         // number of that frame
	lastErr string        // the station's last capture error ("" after a good frame)
	wake    chan struct{} // closed when a new frame or error arrives
	seen    time.Time     // last sign of a viewer (frame written / polled / input)
}

// Seen records that a viewer is still there.
func (r *Remote) Seen() {
	r.mu.Lock()
	r.seen = time.Now()
	r.mu.Unlock()
}

func (r *Remote) put(jpg []byte, errText string) {
	r.mu.Lock()
	if errText != "" {
		r.lastErr = errText
	} else {
		r.last, r.lastErr = jpg, ""
	}
	r.seq++
	if r.wake != nil {
		close(r.wake)
	}
	r.wake = make(chan struct{})
	r.mu.Unlock()
}

// Next waits (at most wait) for a frame newer than after. It returns the
// latest frame, its number and the station's capture error, if any.
func (r *Remote) Next(after int64, wait time.Duration) ([]byte, int64, string) {
	r.Seen()
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		r.mu.Lock()
		if r.wake == nil {
			r.wake = make(chan struct{})
		}
		f, n, e, w := r.last, r.seq, r.lastErr, r.wake
		r.mu.Unlock()
		if n > after {
			return f, n, e
		}
		select {
		case <-w:
		case <-t.C:
			return nil, n, e
		case <-r.done:
			return nil, n, e
		}
	}
}

// LastError is the station's capture error ("" = frames are coming).
func (r *Remote) LastError() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastErr
}

func (r *Remote) close() { r.once.Do(func() { close(r.done) }) }

// Done is closed when the session ends.
func (r *Remote) Done() <-chan struct{} { return r.done }

type remotes struct {
	mu sync.Mutex
	m  map[string]*Remote
}

func (h *Hub) rem() *remotes {
	h.remOnce.Do(func() { h.remotes = &remotes{m: map[string]*Remote{}} })
	return h.remotes
}

// saveScreenshot stores a JPEG under DataDir/screenshots/<station>/.
func (h *Hub) saveScreenshot(c *conn, b protocol.ScreenshotBody) error {
	if len(b.JPEG) < 4 || len(b.JPEG) > maxScreenshot || b.JPEG[0] != 0xFF || b.JPEG[1] != 0xD8 {
		return h.st.WithTx(c.ctx, func(t *store.Tx) error {
			return t.AddSecurityEvent(c.stationID, "bad_screenshot", "warning", "{}")
		})
	}
	if h.DataDir == "" {
		return nil
	}
	c.mu.Lock()
	if time.Since(c.lastShot) < time.Second { // a station can't flood the disk
		c.mu.Unlock()
		return nil
	}
	c.lastShot = time.Now()
	uid := c.userID
	c.mu.Unlock()
	rel := filepath.Join("screenshots", c.stationID, fmt.Sprintf("%s-%s.jpg", time.Now().Format("20060102-150405"), randHex(3)))
	full := filepath.Join(h.DataDir, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(full, b.JPEG, 0o600); err != nil {
		return err
	}
	return h.st.WithTx(c.ctx, func(t *store.Tx) error {
		id, err := t.AddScreenshot(c.stationID, uid, rel, int64(len(b.JPEG)))
		if err == nil {
			h.publish(Event{Kind: "screenshot", StationID: c.stationID, Detail: fmt.Sprint(id)})
		}
		return err
	})
}

// pruneScreenshots deletes files past retention.
func (h *Hub) pruneScreenshots(ctx context.Context) {
	var files []string
	h.st.WithTx(ctx, func(t *store.Tx) error {
		var err error
		files, err = t.ExpiredScreenshots()
		return err
	})
	for _, f := range files {
		os.Remove(filepath.Join(h.DataDir, f))
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

var ErrStationOffline = errors.New("station_offline")

// StartRemote opens a remote session: records it, sends the signed command.
// RemoteOpts: speed/quality and whether the user is told.
type RemoteOpts struct {
	FPS, MaxW, Quality int
	Silent             bool
	Label              string // the admin's display name next to the station's mouse ("" = none)
}

// RemotePreset maps the panel's choice to frame settings.
func RemotePreset(name string) RemoteOpts {
	switch name {
	case "fast": // smooth over a slow link
		return RemoteOpts{FPS: 15, MaxW: 1024, Quality: 40}
	case "sharp": // reading small text
		return RemoteOpts{FPS: 6, MaxW: 1920, Quality: 70}
	}
	return RemoteOpts{FPS: 12, MaxW: 1366, Quality: 50}
}

func (h *Hub) StartRemote(ctx context.Context, stationID string, adminID int64, level, ip string) (*Remote, error) {
	return h.StartRemoteX(ctx, stationID, adminID, level, ip, RemotePreset(""))
}

// StartRemoteX opens a remote session with the given frame settings.
func (h *Hub) StartRemoteX(ctx context.Context, stationID string, adminID int64, level, ip string, o RemoteOpts) (*Remote, error) {
	if level != "view" && level != "control" {
		return nil, errors.New("bad level")
	}
	h.mu.Lock()
	_, online := h.conns[stationID]
	h.mu.Unlock()
	if !online {
		return nil, ErrStationOffline
	}
	r := &Remote{ID: randHex(12), StationID: stationID, AdminID: adminID, Level: level, Frames: make(chan []byte, 1), done: make(chan struct{}), seen: time.Now()}
	if err := h.st.WithTx(ctx, func(t *store.Tx) error {
		if err := t.StartRemote(r.ID, adminID, stationID, level); err != nil {
			return err
		}
		_, err := t.Audit(store.ActorAdmin, fmt.Sprint(adminID), "remote.start", "station:"+stationID, map[string]string{"remote": r.ID, "level": level, "silent": fmt.Sprint(o.Silent)}, ip)
		return err
	}); err != nil {
		return nil, err
	}
	rs := h.rem()
	rs.mu.Lock()
	rs.m[r.ID] = r
	rs.mu.Unlock()
	if _, err := h.Enqueue(ctx, stationID, protocol.CmdStartRemote, protocol.RemoteParams{RemoteID: r.ID, Level: level, FPS: o.FPS, MaxW: o.MaxW, Quality: o.Quality, Silent: o.Silent, Label: o.Label}, time.Minute, fmt.Sprintf("admin:%d", adminID)); err != nil {
		h.StopRemote(context.Background(), r.ID, ip)
		return nil, err
	}
	go func() { // the viewer is gone (tab closed, network): end the session on the station too
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-r.done:
				return
			case <-t.C:
			}
			r.mu.Lock()
			idle := time.Since(r.seen)
			r.mu.Unlock()
			if idle > 15*time.Second { // the viewer left (tab closed, network gone): end it on the station
				h.StopRemote(context.Background(), r.ID, ip)
				return
			}
		}
	}()
	return r, nil
}

// StopRemote ends a session (browser closed, admin pressed stop, station gone).
func (h *Hub) StopRemote(ctx context.Context, id, ip string) {
	rs := h.rem()
	rs.mu.Lock()
	r := rs.m[id]
	delete(rs.m, id)
	rs.mu.Unlock()
	if r == nil {
		return
	}
	r.close()
	h.inputLockEnded(r.StationID, id) // "locked while I control" ends with the control
	h.Enqueue(ctx, r.StationID, protocol.CmdStopRemote, protocol.RemoteParams{RemoteID: id}, time.Minute, fmt.Sprintf("admin:%d", r.AdminID))
	h.st.WithTx(ctx, func(t *store.Tx) error {
		if err := t.EndRemote(id); err != nil {
			return err
		}
		_, err := t.Audit(store.ActorAdmin, fmt.Sprint(r.AdminID), "remote.stop", "station:"+r.StationID, map[string]string{"remote": id}, ip)
		return err
	})
}

// remoteFrame forwards a station frame to the viewer (dropped if the viewer is slow).
func (h *Hub) remoteFrame(c *conn, b protocol.RemoteFrameBody) {
	rs := h.rem()
	rs.mu.Lock()
	r := rs.m[b.RemoteID]
	rs.mu.Unlock()
	if r == nil || r.StationID != c.stationID || len(b.JPEG) > maxScreenshot {
		return
	}
	if b.Error != "" {
		r.put(nil, b.Error)
		return
	}
	r.put(b.JPEG, "")
	for { // a slow viewer gets the newest frame, never a queue of old ones
		select {
		case r.Frames <- b.JPEG:
			return
		default:
		}
		select {
		case <-r.Frames:
		default:
		}
	}
}

// RemoteInput relays one input event from the viewer (control sessions only).
func (h *Hub) RemoteInput(r *Remote, input json.RawMessage) error {
	if r.Level != "control" {
		return errors.New("view_only")
	}
	if len(input) > 1024 {
		return errors.New("too_large")
	}
	h.mu.Lock()
	c := h.conns[r.StationID]
	h.mu.Unlock()
	if c == nil {
		return ErrStationOffline
	}
	c.reply("", protocol.MsgRemoteInput, protocol.RemoteInputBody{RemoteID: r.ID, Input: input})
	return nil
}

// Remote returns a live session by id (nil if none).
func (h *Hub) Remote(id string) *Remote {
	rs := h.rem()
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.m[id]
}

// StationLogPath is where the last uploaded log of a station is kept.
func (h *Hub) StationLogPath(stationID, name string) string {
	if h.DataDir == "" || (name != "service" && name != "shell") || strings.ContainsAny(stationID, `/\:.`) {
		return ""
	}
	return filepath.Join(h.DataDir, "station-logs", stationID, name+".log")
}

func (h *Hub) saveStationLog(stationID string, b protocol.LogUploadBody) {
	p := h.StationLogPath(stationID, b.Name)
	if p == "" || len(b.Text) > 1<<20 {
		return
	}
	os.MkdirAll(filepath.Dir(p), 0o700)
	os.WriteFile(p, []byte(b.Text), 0o600)
}

// InputLock is what the panel shows about a station's locked mouse and keyboard.
type InputLock struct {
	Until       int64  `json:"until"`        // unix; for "while remote" the safety end
	WhileRemote bool   `json:"while_remote"` // until the live view ends
	remoteID    string
}

var inputLocks = struct {
	sync.Mutex
	m map[string]InputLock
}{m: map[string]InputLock{}}

// NoteInputLock records a LockInput the station accepted (minutes 0 = freed).
func (h *Hub) NoteInputLock(stationID string, minutes int, whileRemote bool) {
	inputLocks.Lock()
	defer inputLocks.Unlock()
	if minutes <= 0 && !whileRemote {
		delete(inputLocks.m, stationID)
		return
	}
	l := InputLock{WhileRemote: whileRemote}
	if whileRemote {
		l.Until = time.Now().Add(4 * time.Hour).Unix()
		rs := h.rem()
		rs.mu.Lock()
		for id, r := range rs.m {
			if r.StationID == stationID {
				l.remoteID = id
			}
		}
		rs.mu.Unlock()
	} else {
		l.Until = time.Now().Add(time.Duration(minutes) * time.Minute).Unix()
	}
	inputLocks.m[stationID] = l
}

func (h *Hub) inputLockEnded(stationID, remoteID string) {
	inputLocks.Lock()
	defer inputLocks.Unlock()
	if l, ok := inputLocks.m[stationID]; ok && l.WhileRemote && (l.remoteID == "" || l.remoteID == remoteID) {
		delete(inputLocks.m, stationID)
	}
}

// InputLocks are the stations whose mouse and keyboard are locked now.
func (h *Hub) InputLocks() map[string]InputLock {
	inputLocks.Lock()
	defer inputLocks.Unlock()
	out := map[string]InputLock{}
	now := time.Now().Unix()
	for id, l := range inputLocks.m {
		if l.Until > now {
			out[id] = l
		} else {
			delete(inputLocks.m, id)
		}
	}
	return out
}
