// Package hub is the station side of the server: one outbound mTLS WebSocket
// per station (FR-C1), heartbeats (FR-T1..T4), the command queue with
// ACK -> RESULT (FR-C6, FR-C7), signed policy delivery (FR-E2) and the
// station's requests for login / personal area / logout (FR-ACC1).
package hub

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/accounting"
	"lab-monitor/internal/server/identity"
	"lab-monitor/internal/server/policy"
	"lab-monitor/internal/server/store"
	"lab-monitor/internal/server/updates"
)

// Hub owns the live station connections.
type Hub struct {
	lastGrantCheck int64 // Sweep: temporary grants that ended since then

	st   *store.Store
	id   *identity.Identity
	acct *accounting.Engine
	Log  *log.Logger

	mu    sync.Mutex
	conns map[string]*conn

	subMu sync.Mutex
	subs  map[chan Event]struct{}

	// DataDir is where screenshots are stored ("" = not stored).
	DataDir string
	// Updates: downloaded releases (automatic station updates). nil = off.
	Updates *updates.Store
	remOnce sync.Once
	remotes *remotes
}

// Event is pushed to live subscribers (the admin panel).
type Event struct {
	Kind      string `json:"kind"` // station | command | alert | session
	StationID string `json:"station_id"`
	Detail    string `json:"detail,omitempty"`
}

func New(st *store.Store, id *identity.Identity, acct *accounting.Engine) *Hub {
	return &Hub{st: st, id: id, acct: acct, conns: map[string]*conn{}, subs: map[chan Event]struct{}{},
		Log: log.New(log.Writer(), "hub ", log.LstdFlags)}
}

type conn struct {
	stationID string
	ip        string
	ws        *websocket.Conn
	out       chan protocol.Msg
	ctx       context.Context
	cancel    context.CancelFunc

	polMu          sync.Mutex // sendPolicy
	mu             sync.Mutex
	sessionID      string
	userID         int64
	policyIssuedAt int64
	lastFailed     string
	drifted        bool
	logins         []int64 // login attempt times, for rate limiting
	lastShot       time.Time
}

// CloseAll drops every station connection (server shutdown).
func (h *Hub) CloseAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.conns {
		c.cancel()
	}
}

// Subscribe returns a channel of live events; call the func to stop.
func (h *Hub) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 64)
	h.subMu.Lock()
	h.subs[ch] = struct{}{}
	h.subMu.Unlock()
	return ch, func() {
		h.subMu.Lock()
		delete(h.subs, ch)
		h.subMu.Unlock()
	}
}

func (h *Hub) publish(e Event) {
	h.subMu.Lock()
	defer h.subMu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- e:
		default: // slow subscriber: drop, it will refresh
		}
	}
}

// Connected lists stations with a live connection.
func (h *Hub) Connected() map[string]bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make(map[string]bool, len(h.conns))
	for k := range h.conns {
		out[k] = true
	}
	return out
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ServeStation is the WebSocket endpoint. The request must carry a verified,
// current station certificate.
func (h *Hub) ServeStation(w http.ResponseWriter, r *http.Request) {
	sid, err := h.id.Authenticate(r.Context(), r.TLS)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true}) // no browser origin: mTLS is the check
	if err != nil {
		return
	}
	ws.SetReadLimit(8 << 20) // screenshots / remote frames (base64 JPEG)
	ctx, cancel := context.WithCancel(context.Background())
	c := &conn{stationID: sid, ip: clientIP(r), ws: ws, out: make(chan protocol.Msg, 64), ctx: ctx, cancel: cancel}

	h.mu.Lock()
	if old := h.conns[sid]; old != nil {
		old.cancel() // a newer connection wins
	}
	h.conns[sid] = c
	h.mu.Unlock()

	defer func() {
		cancel()
		h.mu.Lock()
		if h.conns[sid] == c {
			delete(h.conns, sid)
		}
		h.mu.Unlock()
		ws.Close(websocket.StatusNormalClosure, "")
		h.audit(store.ActorStation, sid, "station.disconnected", nil, c.ip)
		rs := h.rem()
		rs.mu.Lock()
		for _, r := range rs.m {
			if r.StationID == sid {
				r.close()
			}
		}
		rs.mu.Unlock()
		h.publish(Event{Kind: "station", StationID: sid, Detail: "disconnected"})
	}()

	go h.writer(c)
	if err := h.onConnect(c); err != nil {
		h.Log.Printf("%s connect: %v", sid, err)
		return
	}
	h.publish(Event{Kind: "station", StationID: sid, Detail: "connected"})
	h.reader(c)
}

func (h *Hub) writer(c *conn) {
	for {
		select {
		case <-c.ctx.Done():
			return
		case m := <-c.out:
			b, _ := json.Marshal(m)
			wctx, cancel := context.WithTimeout(c.ctx, 10*time.Second)
			err := c.ws.Write(wctx, websocket.MessageText, b)
			cancel()
			if err != nil {
				c.cancel()
				return
			}
		}
	}
}

func (c *conn) send(m protocol.Msg) {
	select {
	case c.out <- m:
	case <-c.ctx.Done():
	default:
		c.cancel() // queue full: the station is not reading; drop the connection
	}
}

func (c *conn) reply(id, typ string, body any) {
	m, err := protocol.NewMsg(typ, id, body)
	if err == nil {
		c.send(m)
	}
}

func (c *conn) fail(id, code string) { c.reply(id, protocol.MsgError, protocol.ErrorBody{Code: code}) }

func (h *Hub) onConnect(c *conn) error {
	var hb, shotEvery int64
	var feats map[string]bool
	err := h.st.WithTx(c.ctx, func(t *store.Tx) error {
		if err := t.ResetHeartbeatSeq(c.stationID); err != nil {
			return err
		}
		var err error
		if hb, err = t.SettingInt(store.SetHeartbeatSec); err != nil {
			return err
		}
		if feats, err = t.Features(); err != nil {
			return err
		}
		if feats[store.FeatScreenshots] {
			if shotEvery, err = t.SettingInt(store.SetScreenshotEverySec); err != nil {
				return err
			}
		}
		// resume a session that is still open on this station (service restart, FR-ACC5)
		open, err := t.OpenSessionsForStation(c.stationID)
		if err != nil {
			return err
		}
		if len(open) > 0 {
			c.sessionID, c.userID = open[0].SessionID, open[0].UserID
		}
		_, err = t.Audit(store.ActorStation, c.stationID, "station.connected", "station:"+c.stationID, nil, c.ip)
		return err
	})
	if err != nil {
		return err
	}
	c.reply("", protocol.MsgWelcome, protocol.WelcomeBody{StationID: c.stationID, ServerTime: h.st.Now().Unix(),
		HeartbeatSec: hb, SigningKeys: h.id.TrustedSigningKeys(), Features: feats, ScreenshotEverySec: shotEvery})
	if err := h.sendPolicy(c); err != nil {
		return err
	}
	return h.flushCommands(c, 0)
}

func (h *Hub) reader(c *conn) {
	var offline int64 = 30
	h.st.WithTx(c.ctx, func(t *store.Tx) error {
		v, err := t.SettingInt(store.SetOfflineAfterSec)
		if err == nil && v > 0 {
			offline = v
		}
		return err
	})
	for {
		rctx, cancel := context.WithTimeout(c.ctx, time.Duration(offline)*time.Second)
		_, b, err := c.ws.Read(rctx)
		cancel()
		if err != nil {
			return
		}
		var m protocol.Msg
		if err := json.Unmarshal(b, &m); err != nil {
			c.fail("", "bad_message")
			continue
		}
		if err := h.handle(c, m); err != nil {
			h.Log.Printf("%s %s: %v", c.stationID, m.Type, err)
			c.fail(m.ID, "internal")
		}
	}
}

func decode(m protocol.Msg, v any) error {
	if len(m.Body) == 0 {
		return errors.New("empty body")
	}
	return json.Unmarshal(m.Body, v)
}

func (h *Hub) handle(c *conn, m protocol.Msg) error {
	switch m.Type {
	case protocol.MsgHeartbeat:
		var b protocol.HeartbeatBody
		if decode(m, &b) != nil {
			c.fail(m.ID, "bad_heartbeat")
			return nil
		}
		return h.heartbeat(c, b)
	case protocol.MsgLogin:
		var b protocol.LoginBody
		if decode(m, &b) != nil || len(b.NationalID) > 20 || len(b.Password) > 200 {
			c.fail(m.ID, "bad_request")
			return nil
		}
		return h.login(c, m.ID, b)
	case protocol.MsgEnter:
		var b protocol.SessionRef
		if decode(m, &b) != nil {
			c.fail(m.ID, "bad_request")
			return nil
		}
		r, err := h.acct.Enter(c.ctx, b.SessionID, c.stationID)
		if code := accountingCode(err); code != "" {
			c.fail(m.ID, code)
			return nil
		} else if err != nil {
			return err
		}
		c.reply(m.ID, protocol.MsgReply, protocol.TickBody{SessionID: b.SessionID, AllowedSec: r.AllowedSec, Closing: r.Closing, Ended: r.Ended, EndReason: r.EndReason})
		if r.Ended {
			return h.sessionEnded(c)
		}
		return nil
	case protocol.MsgLogout:
		var b protocol.LogoutBody
		if decode(m, &b) != nil {
			c.fail(m.ID, "bad_request")
			return nil
		}
		reason := store.EndLogout
		if b.Reason == store.EndCrash || b.Reason == store.EndPolicyViolation {
			reason = b.Reason
		}
		err := h.acct.End(c.ctx, b.SessionID, c.stationID, reason, "station:"+c.stationID, c.ip)
		if code := accountingCode(err); code != "" {
			c.fail(m.ID, code)
			// already ended on the server (admin logoff): forget it here too
			c.mu.Lock()
			mine := c.sessionID == b.SessionID
			c.mu.Unlock()
			if mine {
				return h.sessionEnded(c)
			}
			return nil
		} else if err != nil {
			return err
		}
		c.reply(m.ID, protocol.MsgReply, map[string]bool{"ok": true})
		return h.sessionEnded(c)
	case protocol.MsgPersonal:
		var b protocol.SessionRef
		if decode(m, &b) != nil {
			c.fail(m.ID, "bad_request")
			return nil
		}
		p, err := h.acct.Personal(c.ctx, b.SessionID, c.stationID)
		if code := accountingCode(err); code != "" {
			c.fail(m.ID, code)
			return nil
		} else if err != nil {
			return err
		}
		c.reply(m.ID, protocol.MsgReply, p)
		return nil
	case protocol.MsgAck:
		var b protocol.AckBody
		if decode(m, &b) != nil {
			return nil
		}
		return h.ack(c, b)
	case protocol.MsgOfflineUsage:
		var b protocol.OfflineUsageBody
		if decode(m, &b) != nil || b.Seconds < 0 || b.Seconds > 7*86400 {
			c.fail(m.ID, "bad_request")
			return nil
		}
		took, err := h.acct.ReportOfflineUsage(c.ctx, b.SessionID, c.stationID, b.Seconds)
		if code := accountingCode(err); code != "" {
			c.fail(m.ID, code)
			return nil
		} else if err != nil {
			return err
		}
		c.reply(m.ID, protocol.MsgReply, map[string]int64{"charged_sec": took})
		return nil
	case protocol.MsgPrint:
		var b protocol.PrintBody
		if decode(m, &b) != nil {
			c.fail(m.ID, "bad_request")
			return nil
		}
		res, err := h.acct.ChargePrintX(c.ctx, b.SessionID, c.stationID, b.Sheets, b.Color, b.What, b.Started)
		if errors.Is(err, accounting.ErrNoCredit) {
			c.fail(m.ID, "no_credit")
			return nil
		}
		if code := accountingCode(err); code != "" {
			c.fail(m.ID, code)
			return nil
		} else if err != nil {
			c.fail(m.ID, "print_failed")
			return nil
		}
		c.reply(m.ID, protocol.MsgReply, res)
		return nil
	case protocol.MsgRenew:
		var b protocol.RenewBody
		if decode(m, &b) != nil {
			c.fail(m.ID, "bad_request")
			return nil
		}
		e, err := h.id.Renew(c.ctx, c.stationID, []byte(b.CSRPEM), c.ip)
		if err != nil {
			c.fail(m.ID, "renew_failed")
			return nil
		}
		c.reply(m.ID, protocol.MsgReply, e)
		return nil
	case protocol.MsgAutoUpdate:
		var b protocol.AutoUpdateBody
		if decode(m, &b) != nil || !store.ValidAutoUpdateMode(b.Mode) {
			c.fail(m.ID, "bad_request")
			return nil
		}
		code, err := h.stationAutoUpdate(c, b.Mode)
		if err != nil {
			return err
		}
		if code != "" {
			c.fail(m.ID, code)
			return nil
		}
		c.reply(m.ID, protocol.MsgReply, map[string]bool{"ok": true})
		h.publish(Event{Kind: "station", StationID: c.stationID, Detail: "auto_update"})
		return h.sendPolicy(c)
	case protocol.MsgExitPassword:
		var b protocol.ExitPasswordBody
		if decode(m, &b) != nil {
			c.fail(m.ID, "bad_request")
			return nil
		}
		code, err := h.stationExitPassword(c, b)
		if err != nil {
			return err
		}
		if code != "" {
			c.fail(m.ID, code)
			return nil
		}
		c.reply(m.ID, protocol.MsgReply, map[string]bool{"ok": true})
		return h.sendPolicy(c)
	case protocol.MsgScreenshot:
		var b protocol.ScreenshotBody
		if decode(m, &b) != nil {
			return nil
		}
		return h.saveScreenshot(c, b)
	case protocol.MsgLogUpload:
		var b protocol.LogUploadBody
		if decode(m, &b) == nil {
			h.saveStationLog(c.stationID, b)
		}
		return nil
	case protocol.MsgRemoteFrame:
		var b protocol.RemoteFrameBody
		if decode(m, &b) == nil {
			h.remoteFrame(c, b)
		}
		return nil
	case protocol.MsgEvent:
		var b protocol.EventBody
		if decode(m, &b) != nil {
			return nil
		}
		return h.event(c, b)
	default:
		c.fail(m.ID, "unknown_type")
		return nil
	}
}

// accountingCode maps user-facing accounting errors to stable codes.
func accountingCode(err error) string {
	for _, e := range []error{accounting.ErrBadCredentials, accounting.ErrLocked, accounting.ErrInactive,
		accounting.ErrNotYetValid, accounting.ErrExpired, accounting.ErrNoTime, accounting.ErrQuota,
		accounting.ErrConcurrent, accounting.ErrStationBlocked, accounting.ErrSessionClosed,
		accounting.ErrWrongStation, accounting.ErrOutsideHours} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		return "not_found"
	}
	return ""
}

const loginBurst, loginWindow = 10, 60

func (h *Hub) login(c *conn, id string, b protocol.LoginBody) error {
	now := h.st.Now().Unix()
	c.mu.Lock()
	keep := c.logins[:0]
	for _, t := range c.logins {
		if now-t < loginWindow {
			keep = append(keep, t)
		}
	}
	c.logins = append(keep, now)
	n := len(c.logins)
	c.mu.Unlock()
	if n > loginBurst {
		c.fail(id, "rate_limited")
		return nil
	}
	res, err := h.acct.Login(c.ctx, b.NationalID, b.Password, c.stationID, c.ip, b.Force)
	var ce *accounting.ConcurrentError
	if errors.As(err, &ce) {
		c.reply(id, protocol.MsgError, protocol.ErrorBody{Code: "already_logged_in", Station: ce.Station, CanTakeover: ce.CanTakeover})
		return nil
	}
	if code := accountingCode(err); code != "" {
		c.fail(id, code)
		return nil
	} else if err != nil {
		return err
	}
	c.mu.Lock()
	c.sessionID, c.userID = res.SessionID, res.UserID
	c.mu.Unlock()
	c.reply(id, protocol.MsgReply, res)
	h.publish(Event{Kind: "session", StationID: c.stationID, Detail: "start"})
	return h.sendPolicy(c)
}

func (h *Hub) sessionEnded(c *conn) error {
	c.mu.Lock()
	c.sessionID, c.userID = "", 0
	c.mu.Unlock()
	h.publish(Event{Kind: "session", StationID: c.stationID, Detail: "end"})
	return h.sendPolicy(c)
}

func (h *Hub) heartbeat(c *conn, b protocol.HeartbeatBody) error {
	var tick *accounting.TickResult
	var tickSess string
	var lock, alert bool
	var refresh bool
	err := h.st.WithTx(c.ctx, func(t *store.Tx) error {
		integ, _ := json.Marshal(b.Integrity)
		metrics, _ := json.Marshal(b.Metrics)
		sess := ""
		if b.Session != nil {
			sess = b.Session.SessionID
		}
		err := t.RecordHeartbeat(c.stationID, store.Heartbeat{Seq: b.Seq, IP: c.ip, MAC: b.Network.MAC,
			ServiceVersion: b.ServiceVersion, PolicyVersion: b.PolicyVersion, SessionID: sess,
			IntegrityJSON: string(integ), MetricsJSON: string(metrics)})
		if errors.Is(err, store.ErrStaleSeq) {
			return t.AddSecurityEvent(c.stationID, "heartbeat_replay", "warning", fmt.Sprintf(`{"seq":%d}`, b.Seq))
		}
		if err != nil {
			return err
		}
		st, err := t.StationByID(c.stationID)
		if err != nil {
			return err
		}
		if st.Status != store.StationQuarantined && st.Status != store.StationRevoked &&
			!(st.MaintenanceUntil != nil && *st.MaintenanceUntil > t.Now()) && st.Status != store.StationOnline {
			if err := t.SetStationStatus(c.stationID, store.StationOnline); err != nil {
				return err
			}
		}
		failed := b.Integrity.Failed()
		key := fmt.Sprint(failed)
		// remembered per station (not per connection): a restart or an update with
		// the same failing check neither alerts nor locks again
		prev, _ := t.Meta("integrity." + c.stationID)
		changed := key != prev
		if changed {
			if err := t.SetMeta("integrity."+c.stationID, key); err != nil {
				return err
			}
		}
		if len(failed) > 0 && changed {
			d, _ := json.Marshal(map[string]any{"failed": failed})
			if err := t.AddSecurityEvent(c.stationID, "integrity", "critical", string(d)); err != nil {
				return err
			}
			alert = true
			if lock, err = t.Feature(store.FeatAutoLockOnTamper); err != nil {
				return err
			}
		}
		drift := b.Integrity.ClockDriftMS
		bad := drift > 120000 || drift < -120000
		c.mu.Lock()
		newDrift := bad && !c.drifted
		c.drifted = bad
		c.mu.Unlock()
		if newDrift {
			if err := t.AddSecurityEvent(c.stationID, "clock_drift", "warning", fmt.Sprintf(`{"ms":%d}`, drift)); err != nil {
				return err
			}
		}
		validity, err := t.SettingInt(store.SetPolicyValiditySec)
		if err != nil {
			return err
		}
		c.mu.Lock()
		refresh = t.Now() > c.policyIssuedAt+validity/2
		c.mu.Unlock()
		return nil
	})
	if err != nil {
		return err
	}
	if lock {
		if _, err := h.Enqueue(c.ctx, c.stationID, protocol.CmdLockStation, nil, 5*time.Minute, "system:tamper"); err != nil {
			return err
		}
	}
	if alert { // the panel, e-mail and webhook hear about it even when nothing is locked
		h.publish(Event{Kind: "alert", StationID: c.stationID, Detail: "integrity"})
	}
	if b.Seq == 1 {
		h.autoUpdate(c, b.ServiceVersion)
	}
	if b.Session != nil && b.Session.SessionID != "" {
		r, err := h.acct.Tick(c.ctx, b.Session.SessionID, c.stationID)
		if code := accountingCode(err); code != "" {
			// the station thinks a session is open but the server doesn't: tell it to end it
			c.reply("", protocol.MsgTick, protocol.TickBody{SessionID: b.Session.SessionID, Ended: true, EndReason: code})
			c.mu.Lock()
			mine := c.sessionID == b.Session.SessionID
			c.mu.Unlock()
			if mine {
				if err := h.sessionEnded(c); err != nil {
					return err
				}
			}
		} else if err != nil {
			return err
		} else {
			tick, tickSess = &r, b.Session.SessionID
		}
	}
	if tick != nil {
		c.reply("", protocol.MsgTick, protocol.TickBody{SessionID: tickSess, AllowedSec: tick.AllowedSec, Closing: tick.Closing, Ended: tick.Ended, EndReason: tick.EndReason})
		if tick.Ended {
			if err := h.sessionEnded(c); err != nil {
				return err
			}
		}
	}
	if refresh {
		if err := h.sendPolicy(c); err != nil {
			return err
		}
	}
	return h.flushCommands(c, 10)
}

func (h *Hub) sendPolicy(c *conn) error {
	// serialized per connection: versions reach the station in the order they
	// were issued, and the user is read right before issuing
	c.polMu.Lock()
	defer c.polMu.Unlock()
	c.mu.Lock()
	uid := c.userID
	c.mu.Unlock()
	var s protocol.Signed
	err := h.st.WithTx(c.ctx, func(t *store.Tx) error {
		var err error
		s, _, err = policy.Issue(t, h.id.Signer, c.stationID, uid)
		return err
	})
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.policyIssuedAt = h.st.Now().Unix()
	c.mu.Unlock()
	c.reply("", protocol.MsgPolicy, s)
	return nil
}

// RefreshPolicy pushes a fresh policy to one station (or all when stationID is "").
func (h *Hub) RefreshPolicy(stationID string) {
	h.mu.Lock()
	var cs []*conn
	for id, c := range h.conns {
		if stationID == "" || id == stationID {
			cs = append(cs, c)
		}
	}
	h.mu.Unlock()
	for _, c := range cs {
		if err := h.sendPolicy(c); err != nil {
			h.Log.Printf("%s policy: %v", c.stationID, err)
		}
	}
}

func newID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Enqueue stores a command and sends it now if the station is connected (FR-C7).
func (h *Hub) Enqueue(ctx context.Context, stationID, typ string, params any, ttl time.Duration, issuedBy string) (string, error) {
	p := "{}"
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return "", err
		}
		p = string(b)
	}
	id := newID()
	err := h.st.WithTx(ctx, func(t *store.Tx) error {
		if _, err := t.StationByID(stationID); err != nil {
			return err
		}
		if err := t.InsertCommand(store.CommandRow{CommandID: id, StationID: stationID, Type: typ, Params: p,
			IssuedBy: issuedBy, IssuedAt: t.Now(), ExpiresAt: t.Now() + int64(ttl/time.Second)}); err != nil {
			return err
		}
		_, err := t.Audit(store.ActorAdmin, issuedBy, "command."+typ, "station:"+stationID, map[string]string{"command_id": id, "params": p}, "")
		return err
	})
	if err != nil {
		return "", err
	}
	h.publish(Event{Kind: "command", StationID: stationID, Detail: id})
	h.mu.Lock()
	c := h.conns[stationID]
	h.mu.Unlock()
	if c != nil {
		if err := h.flushCommands(c, 10); err != nil { // 0 only on connect (fresh replay guard)
			return id, err
		}
	}
	return id, nil
}

// flushCommands sends queued commands, and re-sends "sent" ones older than resendAfter seconds.
func (h *Hub) flushCommands(c *conn, resendAfter int64) error {
	var toSend []protocol.Signed
	err := h.st.WithTx(c.ctx, func(t *store.Tx) error {
		pend, err := t.PendingCommands(c.stationID)
		if err != nil {
			return err
		}
		for _, p := range pend {
			if p.Status == store.CmdSent && t.Now()-p.UpdatedAt < resendAfter {
				continue
			}
			if p.Status == store.CmdSent && resendAfter == 0 && t.Now()-p.UpdatedAt < 1 {
				continue // just sent by a concurrent flush
			}
			cmd := protocol.Command{ID: p.CommandID, StationID: p.StationID, IssuedAt: t.Now(), ExpiresAt: p.ExpiresAt,
				Nonce: newID(), Type: p.Type, Params: json.RawMessage(p.Params), IssuedBy: p.IssuedBy}
			s, err := h.id.Signer.Sign(protocol.TagCommand, cmd)
			if err != nil {
				return err
			}
			toSend = append(toSend, s)
			if err := t.MarkCommandSent(p.CommandID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, s := range toSend {
		c.reply("", protocol.MsgCommand, s)
	}
	return nil
}

func (h *Hub) ack(c *conn, b protocol.AckBody) error {
	status := map[string]string{protocol.AckReceived: store.CmdAck, protocol.AckExecuting: store.CmdRunning,
		protocol.AckSuccess: store.CmdSuccess, protocol.AckFailed: store.CmdFailed}[b.Status]
	if status == "" {
		return nil
	}
	err := h.st.WithTx(c.ctx, func(t *store.Tx) error {
		if err := t.SetCommandStatus(b.CommandID, c.stationID, status, b.Result); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return t.AddSecurityEvent(c.stationID, "ack_unknown_command", "warning", "{}")
			}
			return err
		}
		if status == store.CmdSuccess || status == store.CmdFailed {
			_, err := t.Audit(store.ActorStation, c.stationID, "command.result", "command:"+b.CommandID,
				map[string]string{"status": status, "result": b.Result}, c.ip)
			return err
		}
		return nil
	})
	if err == nil {
		h.publish(Event{Kind: "command", StationID: c.stationID, Detail: b.CommandID})
	}
	return err
}

func (h *Hub) event(c *conn, b protocol.EventBody) error {
	return h.st.WithTx(c.ctx, func(t *store.Tx) error {
		str := func(k string) string { s, _ := b.Data[k].(string); return s }
		switch b.Kind {
		case "app":
			reason := str("reason")
			if n, ok := b.Data["seconds"].(float64); ok && str("decision") == "ended" {
				reason = fmt.Sprintf("%d", int64(n)) // how long the program ran
			}
			return t.AddAppEvent(store.AppEvent{StationID: c.stationID, UserID: b.UserID, AppName: str("app_name"),
				Path: str("path"), Decision: str("decision"), Reason: reason})
		case "chat":
			// the user answered a message from the kiosk screen
			text := str("text")
			if len(bytes.TrimSpace([]byte(text))) == 0 {
				return nil
			}
			author := "משתמש בעמדה"
			if b.UserID > 0 {
				if u, err := t.UserByID(b.UserID); err == nil {
					author = u.DisplayName
				}
			}
			if _, err := t.AddChatU(c.stationID, b.UserID, false, author, text); err != nil {
				return err
			}
			h.publish(Event{Kind: "chat", StationID: c.stationID, Detail: text})
		case "proxy":
			n, _ := b.Data["bytes"].(float64)
			return t.AddProxyLog(c.stationID, b.UserID, str("dest"), str("decision"), int64(n))
		case "security":
			sev := b.Severity
			if sev != "info" && sev != "warning" && sev != "critical" {
				sev = "warning"
			}
			d, _ := json.Marshal(b.Data)
			if len(d) > 4000 {
				d = d[:4000]
			}
			if err := t.AddSecurityEvent(c.stationID, str("kind"), sev, string(d)); err != nil {
				return err
			}
			h.publish(Event{Kind: "alert", StationID: c.stationID, Detail: str("kind")})
		}
		return nil
	})
}

// Run does the periodic work until ctx ends: close sessions of silent stations,
// expire commands, recompute Online/Degraded/Offline, prune old logs.
func (h *Hub) Run(ctx context.Context, every time.Duration) {
	tk := time.NewTicker(every)
	defer tk.Stop()
	lastPrune := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
		}
		if err := h.Sweep(ctx); err != nil {
			h.Log.Printf("sweep: %v", err)
		}
		if time.Since(lastPrune) > time.Hour {
			lastPrune = time.Now()
			h.st.WithTx(ctx, func(t *store.Tx) error { return t.PruneOld() })
			h.pruneScreenshots(ctx)
		}
	}
}

// Sweep runs one round of the periodic work.
func (h *Hub) Sweep(ctx context.Context) error {
	if _, err := h.acct.SweepStale(ctx); err != nil {
		return err
	}
	// a temporary program grant ended: the stations get a policy without it
	var expired bool
	h.st.WithTx(ctx, func(t *store.Tx) error {
		now := t.Now()
		if h.lastGrantCheck > 0 {
			expired, _ = t.GrantsExpiredBetween(h.lastGrantCheck, now)
		}
		h.lastGrantCheck = now
		return nil
	})
	if expired {
		h.RefreshPolicy("")
	}
	var changed []string
	err := h.st.WithTx(ctx, func(t *store.Tx) error {
		if _, err := t.ExpireCommands(); err != nil {
			return err
		}
		deg, err := t.SettingInt(store.SetDegradedAfterSec)
		if err != nil {
			return err
		}
		off, err := t.SettingInt(store.SetOfflineAfterSec)
		if err != nil {
			return err
		}
		sts, err := t.ListStations()
		if err != nil {
			return err
		}
		for _, s := range sts {
			if s.Revoked || s.Status == store.StationProvisioning || s.Status == store.StationQuarantined {
				continue
			}
			want := store.StationOffline
			if s.MaintenanceUntil != nil && *s.MaintenanceUntil > t.Now() {
				want = store.StationMaintenance
			} else if s.LastHeartbeat != nil {
				age := t.Now() - *s.LastHeartbeat
				switch {
				case age < deg:
					want = store.StationOnline
				case age <= off:
					want = store.StationDegraded
				}
			}
			if want != s.Status {
				if err := t.SetStationStatus(s.StationID, want); err != nil {
					return err
				}
				changed = append(changed, s.StationID)
			}
		}
		return nil
	})
	for _, id := range changed {
		h.publish(Event{Kind: "station", StationID: id, Detail: "status"})
	}
	return err
}

func (h *Hub) audit(actorType, actorID, action string, details any, ip string) {
	h.st.WithTx(context.Background(), func(t *store.Tx) error {
		_, err := t.Audit(actorType, actorID, action, "station:"+actorID, details, ip)
		return err
	})
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(protocol.ErrorBody{Code: msg})
}
